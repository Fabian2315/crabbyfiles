//! Crabby Store / Updater — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies).
//!
//! Honest scope: the catalog is a local manifest of Crabby suite
//! apps (free, MIT; no purchases, no telemetry). Remote manifest
//! fetch over HTTPS, Ed25519 verification, SHA-256 artifact
//! verification, and install staging are real (`crabby_store::
//! remote`), but no production store server or signing key exists
//! yet, so GUI downloads stay clearly labeled simulated until a
//! remote manifest is configured (debug env fixture, see
//! `docs/UPDATES.md` / `docs/SIGNING.md`).
//!
//!   crabby-store [--theme light|dark|glass] [--locale en|es|fr|de]
//!   crabby-store --render out.png          (headless screenshot)
//!   crabby-store --once                    (text catalog, then exit)
//!   crabby-store --check-updates           (configured remote, if any)
//!   crabby-store --check-remote <url> --pubkey <64 hex>
//!   crabby-store --download <app-id> --manifest-url <url> --pubkey <hex> --stage-dir <dir>
//!   crabby-store --generate-signing-key <seed-file>   (offline release tooling)
//!   crabby-store --sign-manifest <unsigned.txt> --seed-file <f> --out <signed.txt>
//!
//! Keyboard / assistive tech (issue #9): every control registers
//! a name/role/state via `push_semantic`, so one registry serves
//! pointer, keyboard and AT. Tab/Shift+Tab traverse with a
//! visible focus ring, arrows move within the nav / app-list /
//! channel roving groups (selection follows focus; Enter opens
//! the focused app), Alt+F/B/C/U are mnemonics, Ctrl+F focuses
//! search, Enter/Space activates, and the audited tree is
//! published to the AT-SPI bridge on Unix. The channel and
//! batch install/uninstall dialogs are modal in the registry.
//! Batch execution is synchronous (plan, confirm, then honest
//! per-item outcomes; no invented progress). Not yet verified
//! with a real screen reader.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use crabby_store::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
const NAVY: Color = Color::rgb(0x12, 0x2a, 0x4a);
const NAVY_DEEP: Color = Color::rgb(0x0b, 0x1c, 0x33);
const PAPER: Color = Color::rgb(0xf7, 0xf3, 0xec);
/// Simulated artifact size for preview downloads (real sizes come
/// from the signed manifest; the catalog deliberately invents none).
const DEMO_TOTAL: u64 = 4_200_000;
const DEMO_RATE: f64 = 1_600_000.0; // bytes/sec, simulated

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_right(&self, p: &mut Painter, s: &str, right: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, right - self.width(s, size), baseline, size, c);
    }
    fn draw_center(&self, p: &mut Painter, s: &str, cx: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, c);
    }
    /// Greedy word wrap to `max_w`; returns at most `max_lines` lines,
    /// ellipsizing the last one if text remains.
    fn wrap(&self, s: &str, size: f32, max_w: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
            let trial = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&trial, size) <= max_w || cur.is_empty() {
                cur = trial;
            } else {
                lines.push(std::mem::take(&mut cur));
                cur = word.to_string();
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        if lines.len() == max_lines {
            let joined: usize = lines.iter().map(|l| l.len() + 1).sum();
            if joined < s.len() {
                let last = lines.last_mut().unwrap();
                while self.width(&format!("{last}…"), size) > max_w && last.pop().is_some() {}
                last.push('…');
            }
        }
        lines
    }
}

// ------------------------------------------------------------------- app

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Home,
    Updates,
    Library,
    Detail,
}

struct App {
    theme: Theme,
    locale: Locale,
    catalog: Catalog,
    store: Store,
    view: View,
    selected: String,
    query: String,
    /// Home category filter (left nav); None = all categories.
    category: Option<Category>,
    /// First visible card row (Home grid / Updates / Library
    /// lists scroll; the catalog no longer fits one screen).
    scroll_rows: usize,
    hover: Point,
    status: String,
    /// Seconds spent in Verifying/Installing per app (simulated).
    stage_secs: HashMap<String, f64>,
    download_secs: HashMap<String, f64>,
    /// Remote config when one exists (pinned, or debug env fixture).
    /// `None` is the shipped state: no store server/key yet.
    remote_config: Option<RemoteConfig>,
    /// Last signature-verified remote manifest, if a check ran.
    /// Invariant: only ever set from the gated check path
    /// (signature + channel + freshness/anti-rollback) or the
    /// labeled test-signed demo fixture, so rollback planning may
    /// treat its presence as `manifest_verified`.
    remote_manifest: Option<Manifest>,
    remote_rx: Option<mpsc::Receiver<RemoteMsg>>,
    real_downloading: HashSet<String>,
    cancel_download: Arc<AtomicBool>,
    checking: bool,
    /// Update channel policy (engine channels module).
    channel: Channel,
    channel_dialog: bool,
    /// Host-conditions dialog (Leap-27 GUI wiring of the
    /// Leap-7 probe): observed battery/AC/link facts with
    /// unknowns named, never guessed. Read-only; opening it
    /// downloads and installs nothing.
    host_dialog: bool,
    host_probe: Option<HostProbe>,
    /// Artifact picker dialog (Leap-29): install the selected
    /// app from a local file that verifies exactly against
    /// the signature-verified manifest entry. Two-step:
    /// Verify arms the confirm, Confirm installs through the
    /// journaled verified path. Never executes the artifact.
    artifact_dialog: bool,
    artifact_path: String,
    artifact_note: String,
    /// (app id, path) verified and awaiting Confirm install.
    artifact_pending: Option<(String, String)>,
    /// Update-plan dialog (Leap-30): aggregated updates
    /// report over the verified manifest (security first,
    /// held named, download/delta totals). Read-only.
    updates_dialog: bool,
    /// Library detail dialog (Leap-31): full bounded audit
    /// findings with the two-step reclaim inside the modal.
    library_dialog: bool,
    /// Wishlist / collections dialog (Leap-32): local-only
    /// wished apps grouped by collection, persisted in the
    /// store home; wishing installs/transmits nothing.
    wishlist_dialog: bool,
    wishlist: Wishlist,
    wishlist_blocked: Option<String>,
    wishlist_collection: String,
    wishlist_demo: bool,
    /// Ratings/reviews dialog (Leap-33): local-only
    /// reviews with moderation states, persisted in the
    /// store home; nothing is published.
    reviews_dialog: bool,
    reviews: Reviews,
    reviews_blocked: Option<String>,
    reviews_demo: bool,
    /// Download-queue dialog (Leap-33): persisted queue
    /// state with pause/resume/retry + integrity states.
    /// State only; bytes move via the verified path.
    queue_dialog: bool,
    queue: DownloadQueue,
    queue_blocked: Option<String>,
    queue_demo: bool,
    /// Storage usage / clear-cache dialog (Leap-34):
    /// live-measured sizes by category; confirmed clear
    /// removes cache/logs contents only.
    storage_dialog: bool,
    usage: StorageUsage,
    usage_blocked: Option<String>,
    storage_demo: bool,
    storage_plan_armed: bool,
    /// Gift / redeem dialog (Leap-34): format check +
    /// redeem plan; codes never stored or logged.
    gift_dialog: bool,
    gift_plans: GiftPlans,
    gift_blocked: Option<String>,
    gift_demo: bool,
    gift_plan_armed: bool,
    /// Sharing dialog (Leap-35): owned/shared/borrowed
    /// records + share plan; local only, no backend.
    sharing_dialog: bool,
    sharing: Sharing,
    sharing_blocked: Option<String>,
    sharing_demo: bool,
    sharing_plan_armed: bool,
    /// Bundles dialog (Leap-35): recorded bundles +
    /// complete-my-bundle quote/plan; no checkout.
    bundles_dialog: bool,
    bundles: Bundles,
    bundles_blocked: Option<String>,
    bundles_demo: bool,
    bundles_plan_armed: bool,
    /// Price history dialog (Leap-36): recorded
    /// observations + sale alerts; local only, no feed.
    price_dialog: bool,
    price_history: PriceHistory,
    price_blocked: Option<String>,
    price_demo: bool,
    price_plan_armed: bool,
    /// App detail media + declarations dialog (Leap-37):
    /// recorded gallery/permissions/privacy; no backend.
    media_dialog: bool,
    app_detail: AppDetail,
    media_blocked: Option<String>,
    media_demo: bool,
    media_plan_armed: bool,
    /// Install size + device compatibility dialog
    /// (Leap-38): recorded requirements vs recorded
    /// device; no probe, no download/install.
    compat_dialog: bool,
    compat_book: CompatBook,
    compat_blocked: Option<String>,
    compat_demo: bool,
    compat_plan_armed: bool,
    /// Editorial collections dialog (Leap-39): recorded
    /// curated collections; local only, no server.
    editorial_dialog: bool,
    editorial_book: EditorialBook,
    editorial_blocked: Option<String>,
    editorial_demo: bool,
    editorial_plan_armed: bool,
    /// Parental controls dialog (Leap-39): recorded
    /// profiles/ratings/approvals; local gate only.
    parental_dialog: bool,
    parental_book: ParentalBook,
    parental_blocked: Option<String>,
    parental_demo: bool,
    parental_plan_armed: bool,
    /// Pre-orders dialog (Leap-40): recorded offers +
    /// reservations; local only, nothing charged.
    preorder_dialog: bool,
    preorder_book: PreorderBook,
    preorder_blocked: Option<String>,
    preorder_demo: bool,
    preorder_plan_armed: bool,
    /// Add-ons dialog (Leap-40): recorded catalog +
    /// ownership; local only, nothing bought.
    addons_dialog: bool,
    addons_book: AddonsBook,
    addons_blocked: Option<String>,
    addons_demo: bool,
    addons_plan_armed: bool,
    /// Update-notes diff dialog (Leap-41): recorded notes
    /// for two versions; local only, nothing installed.
    notes_diff_dialog: bool,
    notes_diff_book: UpdateNotesDiffBook,
    notes_diff_blocked: Option<String>,
    notes_diff_demo: bool,
    notes_diff_plan_armed: bool,
    /// Sandbox grants dialog (Leap-41): recorded per-app
    /// permission grants; local decisions only.
    grants_dialog: bool,
    grants_book: SandboxGrantsBook,
    grants_blocked: Option<String>,
    grants_demo: bool,
    grants_plan_armed: bool,
    /// Developer responses dialog (Leap-42): recorded
    /// response lifecycle; local only, nothing published.
    responses_dialog: bool,
    responses_book: DevResponsesBook,
    responses_blocked: Option<String>,
    responses_demo: bool,
    responses_plan_armed: bool,
    /// Search facets dialog (Leap-42): recorded catalog
    /// filters/facet counts; no server searched.
    facets_dialog: bool,
    facets_book: SearchFacetsBook,
    facets_blocked: Option<String>,
    facets_demo: bool,
    facets_plan_armed: bool,
    /// Leap-43 bundle_depth dialog: recorded local
    /// model only.
    bundle_depth_dialog: bool,
    bundle_depth_book: BundleDepthBook,
    bundle_depth_blocked: Option<String>,
    bundle_depth_demo: bool,
    bundle_depth_plan_armed: bool,
    /// Leap-43 region_pricing dialog: recorded local
    /// model only.
    region_pricing_dialog: bool,
    region_pricing_book: RegionPricingBook,
    region_pricing_blocked: Option<String>,
    region_pricing_demo: bool,
    region_pricing_plan_armed: bool,
    /// Leap-44 subscriptions dialog: recorded local
    /// model only.
    subscriptions_dialog: bool,
    subscriptions_book: SubscriptionsBook,
    subscriptions_blocked: Option<String>,
    subscriptions_demo: bool,
    subscriptions_plan_armed: bool,
    /// Leap-45 family_approvals dialog: recorded local model only.
    family_approvals_dialog: bool,
    family_approvals_book: FamilyApprovalsBook,
    family_approvals_blocked: Option<String>,
    family_approvals_demo: bool,
    family_approvals_plan_armed: bool,
    /// Leap-45 update_scheduling dialog: recorded local model only.
    update_scheduling_dialog: bool,
    update_scheduling_book: UpdateSchedulingBook,
    update_scheduling_blocked: Option<String>,
    update_scheduling_demo: bool,
    update_scheduling_plan_armed: bool,
    /// Leap-46 download_history dialog: recorded local model only.
    download_history_dialog: bool,
    download_history_book: DownloadHistoryBook,
    download_history_blocked: Option<String>,
    download_history_demo: bool,
    download_history_plan_armed: bool,
    ratings_histogram_dialog: bool,
    ratings_histogram_book: RatingsHistogramBook,
    ratings_histogram_blocked: Option<String>,
    ratings_histogram_demo: bool,
    ratings_histogram_plan_armed: bool,
    /// Leap-46 developer_verification dialog: recorded local model only.
    developer_verification_dialog: bool,
    developer_verification_book: DeveloperVerificationBook,
    developer_verification_blocked: Option<String>,
    developer_verification_demo: bool,
    developer_verification_plan_armed: bool,
    /// Rollback consent collected in the channel dialog, bound to
    /// one exact (app, from, to) candidate. Both flags start
    /// false, reset on close/cancel/channel switch, and are
    /// required before a rollback can execute.
    rollback_consent: Option<RollbackConsent>,
    /// Explicit `--view rollback` demo fixture: an in-memory,
    /// test-signed scenario so the dialog can be screenshot/QA'd.
    /// Execution is refused in this mode and nothing persists.
    rollback_demo: bool,
    /// Explicit `--view plan` demo fixture: test-signed manifest
    /// so the install-plan panel (incl. the disk-space preflight
    /// against the real stage volume) can be screenshot/QA'd.
    /// Execution is refused in this mode and nothing persists.
    plan_demo: bool,
    /// Last library integrity audit (Library view panel), if run.
    library_audit: Option<LibraryAudit>,
    /// Portability panel (Library view): last export/import
    /// note, and whether an import preview is armed for apply.
    portability_note: Option<String>,
    import_armed: bool,
    /// Reclaim is two-step: first click arms, second executes.
    reclaim_armed: bool,
    /// Explicit `--view audit` demo fixture: in-memory audit
    /// findings for screenshot QA; reclaim refuses, nothing deletes.
    audit_demo: bool,
    /// Explicit `--view policy` demo fixture: in-memory
    /// pin/skip/hold policy plus a test-signed manifest so the
    /// held-offer decisions can be screenshot/QA'd. Policy
    /// buttons refuse in this mode and nothing persists.
    policy_demo: bool,
    /// Explicit `--view rollout` demo fixture: in-memory device
    /// id plus a test-signed manifest at a partial rollout wave,
    /// so one offer is deferred and one is offered. Policy
    /// buttons refuse in this mode and nothing persists.
    rollout_demo: bool,
    /// Explicit `--view security` demo fixture: test-signed
    /// manifest with a security floor the installed build is
    /// below, plus pin/hold/rollout deferral it overrides.
    /// Policy buttons refuse; nothing persists.
    security_demo: bool,
    /// Batch install/uninstall dialog (Leap-26): plan first,
    /// confirmation bound to the exact field contents, then
    /// the synchronous journaled executors. Pending journals
    /// are surfaced here and recovery is explicit.
    batch_dialog: bool,
    batch_mode: BatchMode,
    batch_apps: String,
    batch_manifest: String,
    batch_pubkey: String,
    batch_artifacts: String,
    batch_note: String,
    batch_pending: Option<BatchPending>,
    /// Explicit `--view batch` demo fixture: labeled preview,
    /// execution/recovery refuse and nothing persists.
    batch_demo: bool,
    /// Persisted real state (installed/history/channel/anti-
    /// rollback clock). Preview seed state is never written here.
    state: StoreState,
    /// True once a state file exists (loaded or saved by us).
    persisted: bool,
    /// State file present but malformed: refuse to overwrite it.
    state_blocked: bool,
    home: PathBuf,
    /// Semantic hit registry rebuilt each frame (Tab order).
    hits: suite::Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    /// Focus to apply after the next registry sync (dialog
    /// open/close, detail open/back, uninstall).
    pending_focus: Option<String>,
}

/// Why a verified download is running, so completion records the
/// right history (install vs rollback) and honest status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BatchMode {
    Install,
    Uninstall,
}

/// Confirmation for one exact batch input set. Any field edit,
/// mode switch or dialog close discards it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BatchPending {
    mode: BatchMode,
    apps: String,
    manifest: String,
    pubkey: String,
    artifacts: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DownloadKind {
    Install,
    Rollback { from: Version },
}

enum RemoteMsg {
    Checked(Result<(Manifest, Vec<UpdateOffer>, ManifestFreshness), String>),
    Progress(String, u64, u64),
    Downloaded(String, DownloadKind, Result<String, String>),
}

/// Consent for one exact rollback candidate. A candidate change
/// (different app/from/to) never inherits earlier consent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RollbackConsent {
    app_id: String,
    from: Version,
    to: Version,
    confirmed: bool,
    data_ack: bool,
}

/// Channel-dialog rollback state: offered only when the planner
/// says the rollback is eligible modulo the two acknowledgements
/// (i.e. `plan_rollback(.., false, false)` refuses solely with
/// `NotConfirmed`); every other outcome is an honest refusal.
#[derive(Clone, Debug, PartialEq)]
enum RollbackOffer {
    Eligible {
        app_id: String,
        from: Version,
        to: Version,
        entry: ManifestEntry,
        warnings: Vec<String>,
    },
    Refused(String),
}

/// Stage/install roots. `CRABBY_STORE_HOME` overrides; the default
/// is under the OS temp dir because staging is a verified cache,
/// not a system install (nothing here executes an installer).
fn store_home() -> PathBuf {
    std::env::var_os("CRABBY_STORE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("crabby-store"))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl App {
    fn new(theme: Theme) -> Self {
        Self::with_home(theme, store_home())
    }

    fn with_home(theme: Theme, home: PathBuf) -> Self {
        let catalog = builtin_catalog();
        let mut store = Store::new();
        // Crash recovery first (Leap-17 GUI wiring, Leap-25
        // batch journals): a journal left by an interrupted
        // verified install / install batch / uninstall batch
        // is reconciled before state is read, so the GUI never
        // shows the pre-crash version while verified bytes sit
        // installed (or claims bytes that never landed).
        // Executors refuse while any other journal is pending,
        // so more than one pending journal means something
        // outside the executors wrote them: recover none, keep
        // all, and say so. Refusals keep the journal and block
        // new installs at begin time.
        let mut recovery_note: Option<String> = None;
        let pending: Vec<&str> = [
            ("install", txn_path(&home).is_file()),
            ("install batch", install_batch_txn_path(&home).is_file()),
            ("uninstall", uninstall_txn_path(&home).is_file()),
        ]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(name, _)| name)
        .collect();
        match pending.as_slice() {
            [] => {}
            ["install"] => match recover_installs(&home, now_unix()) {
                Ok((report, _)) => recovery_note = Some(report.summary()),
                Err(e) => {
                    recovery_note = Some(format!(
                        "install recovery failed: {e}; journal kept, new installs will refuse until it is resolved"
                    ));
                }
            },
            ["install batch"] => match recover_install_batch(&home, now_unix()) {
                Ok(report) => {
                    recovery_note = Some(format!("install batch recovery: {}", report.summary()))
                }
                Err(e) => {
                    recovery_note = Some(format!(
                        "install batch recovery failed: {e}; journal kept, new installs will refuse until it is resolved"
                    ));
                }
            },
            ["uninstall"] => match recover_uninstalls(&home, now_unix()) {
                Ok(report) => {
                    recovery_note = Some(format!("uninstall recovery: {}", report.summary()))
                }
                Err(e) => {
                    recovery_note = Some(format!(
                        "uninstall recovery failed: {e}; journal kept, new installs will refuse until it is resolved"
                    ));
                }
            },
            many => {
                recovery_note = Some(format!(
                    "multiple pending journals ({}); none recovered automatically, journals kept for a human decision, new installs will refuse until resolved",
                    many.join(", ")
                ));
            }
        }
        let recovered = recovery_note.is_some();
        let (state, persisted, state_blocked, state_note) = match load_state(&home) {
            Ok(Some(state)) => {
                for (id, version) in &state.installed {
                    store.set_installed(id, version.clone());
                }
                let note = format!(
                    "Installed state loaded from {}",
                    state_path(&home).display()
                );
                (state, true, false, Some(note))
            }
            Ok(None) if recovered => {
                // Recovery ran but no state file exists (e.g.
                // rolled back a first install): show the real
                // empty state, never the preview seed.
                (StoreState::default(), true, false, recovery_note.clone())
            }
            Ok(None) => {
                // Preview seed state so every lifecycle chip is
                // visible and honest-labeled in the footer; not
                // read from disk and never persisted as real.
                let v = |s: &str| Version::parse(s).unwrap();
                store.set_installed("com.crabbyfiles.files", v("0.1.3"));
                store.set_installed("com.crabbyfiles.task-manager", v("0.1.2"));
                let _ = store.apply(
                    "com.crabbyfiles.task-manager",
                    StoreEvent::UpdateFound {
                        available: v("0.2.0"),
                    },
                );
                store.set_installed("com.crabbyfiles.shell", v("0.2.0"));
                store.set_installed("com.crabbyfiles.store", v("0.2.0"));
                let _ = store.apply(
                    "com.crabbyfiles.terminal",
                    StoreEvent::RequestInstall {
                        target: v("0.2.0"),
                        total_bytes: DEMO_TOTAL,
                    },
                );
                let _ = store.apply("com.crabbyfiles.terminal", StoreEvent::DownloadStarted);
                let _ = store.apply(
                    "com.crabbyfiles.terminal",
                    StoreEvent::DownloadProgressed {
                        downloaded: DEMO_TOTAL * 62 / 100,
                    },
                );
                (StoreState::default(), false, false, None)
            }
            Err(e) => (
                StoreState::default(),
                false,
                true,
                Some(format!(
                    "Store state file is malformed and will not be overwritten: {e}"
                )),
            ),
        };
        let channel = state.channel.clone();
        let (wishlist, wishlist_blocked) = match load_wishlist(&home) {
            Ok(w) => (w.unwrap_or_default(), None),
            Err(e) => (Wishlist::default(), Some(e)),
        };
        let (reviews, reviews_blocked) = match load_reviews(&home) {
            Ok(r) => (r.unwrap_or_default(), None),
            Err(e) => (Reviews::default(), Some(e)),
        };
        let (queue, queue_blocked) = match load_queue(&home) {
            Ok(q) => (q.unwrap_or_default(), None),
            Err(e) => (DownloadQueue::default(), Some(e)),
        };
        let (usage, usage_blocked) = match load_usage(&home) {
            Ok(u) => (u.unwrap_or_default(), None),
            Err(e) => (StorageUsage::default(), Some(e)),
        };
        let (gift_plans, gift_blocked) = match load_gift_plans(&home) {
            Ok(g) => (g.unwrap_or_default(), None),
            Err(e) => (GiftPlans::default(), Some(e)),
        };
        let (sharing, sharing_blocked) = match load_sharing(&home) {
            Ok(s) => (s.unwrap_or_default(), None),
            Err(e) => (Sharing::default(), Some(e)),
        };
        let (bundles, bundles_blocked) = match load_bundles(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (Bundles::default(), Some(e)),
        };
        let (price_history, price_blocked) = match load_price_history(&home) {
            Ok(p) => (p.unwrap_or_default(), None),
            Err(e) => (PriceHistory::default(), Some(e)),
        };
        let (app_detail, media_blocked) = match load_app_detail(&home) {
            Ok(d) => (d.unwrap_or_default(), None),
            Err(e) => (AppDetail::default(), Some(e)),
        };
        let (compat_book, compat_blocked) = match load_compat(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (CompatBook::default(), Some(e)),
        };
        let (editorial_book, editorial_blocked) = match load_editorial(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (EditorialBook::default(), Some(e)),
        };
        let (parental_book, parental_blocked) = match load_parental(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (ParentalBook::default(), Some(e)),
        };
        let (preorder_book, preorder_blocked) = match load_preorder(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (PreorderBook::default(), Some(e)),
        };
        let (addons_book, addons_blocked) = match load_addons(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (AddonsBook::default(), Some(e)),
        };
        let (notes_diff_book, notes_diff_blocked) = match load_update_notes_diff(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (UpdateNotesDiffBook::default(), Some(e)),
        };
        let (grants_book, grants_blocked) = match load_sandbox_grants(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (SandboxGrantsBook::default(), Some(e)),
        };
        let (responses_book, responses_blocked) = match load_dev_responses(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (DevResponsesBook::default(), Some(e)),
        };
        let (facets_book, facets_blocked) = match load_search_facets(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (SearchFacetsBook::default(), Some(e)),
        };
        let (bundle_depth_book, bundle_depth_blocked) = match load_bundle_depth(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (BundleDepthBook::default(), Some(e)),
        };
        let (region_pricing_book, region_pricing_blocked) = match load_region_pricing(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (RegionPricingBook::default(), Some(e)),
        };
        let (subscriptions_book, subscriptions_blocked) = match load_subscriptions(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (SubscriptionsBook::default(), Some(e)),
        };
        let (family_approvals_book, family_approvals_blocked) = match load_family_approvals(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (FamilyApprovalsBook::default(), Some(e)),
        };
        let (update_scheduling_book, update_scheduling_blocked) =
            match load_update_scheduling(&home) {
                Ok(b) => (b.unwrap_or_default(), None),
                Err(e) => (UpdateSchedulingBook::default(), Some(e)),
            };
        let (download_history_book, download_history_blocked) = match load_download_history(&home) {
            Ok(b) => (b.unwrap_or_default(), None),
            Err(e) => (DownloadHistoryBook::default(), Some(e)),
        };
        let (ratings_histogram_book, ratings_histogram_blocked) =
            match load_ratings_histogram(&home) {
                Ok(b) => (b.unwrap_or_default(), None),
                Err(e) => (RatingsHistogramBook::default(), Some(e)),
            };
        let (developer_verification_book, developer_verification_blocked) =
            match load_developer_verification(&home) {
                Ok(b) => (b.unwrap_or_default(), None),
                Err(e) => (DeveloperVerificationBook::default(), Some(e)),
            };
        let remote_config = remote_config_from_env().ok().flatten();
        let status = match (&state_note, &remote_config) {
            (Some(note), _) if state_blocked => note.clone(),
            (Some(_), None) if persisted => format!(
                "Installed state loaded ({} channel) - simulated downloads until a verified remote manifest is configured - no purchases, no telemetry",
                channel.name()
            ),
            _ => match &remote_config {
            Some(cfg) => format!(
                "{} · Check for updates fetches over HTTPS · no purchases, no telemetry",
                cfg.source_label
            ),
            None => "Local catalog · simulated downloads (no remote store configured) · no purchases, no telemetry".into(),
            },
        };
        let status = match &recovery_note {
            Some(note) if !status.contains(note.as_str()) => {
                format!("{note} - {status}")
            }
            _ => status,
        };
        Self {
            theme,
            locale: Locale::from_env(),
            selected: "com.crabbyfiles.files".to_string(),
            catalog,
            store,
            view: View::Home,
            query: String::new(),
            category: None,
            scroll_rows: 0,
            hover: Point::new(-1.0, -1.0),
            status,
            stage_secs: HashMap::new(),
            download_secs: HashMap::new(),
            remote_config,
            remote_manifest: None,
            remote_rx: None,
            real_downloading: HashSet::new(),
            cancel_download: Arc::new(AtomicBool::new(false)),
            checking: false,
            channel,
            channel_dialog: false,
            host_dialog: false,
            host_probe: None,
            artifact_dialog: false,
            updates_dialog: false,
            library_dialog: false,
            wishlist_dialog: false,
            wishlist,
            wishlist_blocked,
            wishlist_collection: DEFAULT_COLLECTION.to_string(),
            wishlist_demo: false,
            reviews_dialog: false,
            reviews,
            reviews_blocked,
            reviews_demo: false,
            queue_dialog: false,
            queue,
            queue_blocked,
            queue_demo: false,
            storage_dialog: false,
            usage,
            usage_blocked,
            storage_demo: false,
            storage_plan_armed: false,
            gift_dialog: false,
            gift_plans,
            gift_blocked,
            gift_demo: false,
            gift_plan_armed: false,
            sharing_dialog: false,
            sharing,
            sharing_blocked,
            sharing_demo: false,
            sharing_plan_armed: false,
            bundles_dialog: false,
            bundles,
            bundles_blocked,
            bundles_demo: false,
            bundles_plan_armed: false,
            price_dialog: false,
            price_history,
            price_blocked,
            price_demo: false,
            price_plan_armed: false,
            media_dialog: false,
            app_detail,
            media_blocked,
            media_demo: false,
            media_plan_armed: false,
            compat_dialog: false,
            compat_book,
            compat_blocked,
            compat_demo: false,
            compat_plan_armed: false,
            editorial_dialog: false,
            editorial_book,
            editorial_blocked,
            editorial_demo: false,
            editorial_plan_armed: false,
            parental_dialog: false,
            parental_book,
            parental_blocked,
            parental_demo: false,
            parental_plan_armed: false,
            preorder_dialog: false,
            preorder_book,
            preorder_blocked,
            preorder_demo: false,
            preorder_plan_armed: false,
            addons_dialog: false,
            addons_book,
            addons_blocked,
            addons_demo: false,
            addons_plan_armed: false,
            notes_diff_dialog: false,
            notes_diff_book,
            notes_diff_blocked,
            notes_diff_demo: false,
            notes_diff_plan_armed: false,
            grants_dialog: false,
            grants_book,
            grants_blocked,
            grants_demo: false,
            grants_plan_armed: false,
            responses_dialog: false,
            responses_book,
            responses_blocked,
            responses_demo: false,
            responses_plan_armed: false,
            facets_dialog: false,
            facets_book,
            facets_blocked,
            facets_demo: false,
            facets_plan_armed: false,
            bundle_depth_dialog: false,
            bundle_depth_book,
            bundle_depth_blocked,
            bundle_depth_demo: false,
            bundle_depth_plan_armed: false,
            region_pricing_dialog: false,
            region_pricing_book,
            region_pricing_blocked,
            region_pricing_demo: false,
            region_pricing_plan_armed: false,
            subscriptions_dialog: false,
            subscriptions_book,
            subscriptions_blocked,
            subscriptions_demo: false,
            subscriptions_plan_armed: false,
            family_approvals_dialog: false,
            family_approvals_book,
            family_approvals_blocked,
            family_approvals_demo: false,
            family_approvals_plan_armed: false,
            update_scheduling_dialog: false,
            update_scheduling_book,
            update_scheduling_blocked,
            update_scheduling_demo: false,
            update_scheduling_plan_armed: false,
            download_history_dialog: false,
            download_history_book,
            download_history_blocked,
            download_history_demo: false,
            download_history_plan_armed: false,
            ratings_histogram_dialog: false,
            ratings_histogram_book,
            ratings_histogram_blocked,
            ratings_histogram_demo: false,
            ratings_histogram_plan_armed: false,
            developer_verification_dialog: false,
            developer_verification_book,
            developer_verification_blocked,
            developer_verification_demo: false,
            developer_verification_plan_armed: false,
            artifact_path: String::new(),
            artifact_note: String::new(),
            artifact_pending: None,
            rollback_consent: None,
            rollback_demo: false,
            plan_demo: false,
            library_audit: None,
            portability_note: None,
            import_armed: false,
            reclaim_armed: false,
            audit_demo: false,
            policy_demo: false,
            rollout_demo: false,
            security_demo: false,
            batch_dialog: false,
            batch_mode: BatchMode::Install,
            batch_apps: String::new(),
            batch_manifest: String::new(),
            batch_pubkey: String::new(),
            batch_artifacts: String::new(),
            batch_note: String::new(),
            batch_pending: None,
            batch_demo: false,
            state,
            persisted,
            state_blocked,
            home,
            hits: suite::Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            pending_focus: None,
        }
    }

    /// Save real state. Simulated/preview transitions never call
    /// this; only verified installs, real uninstalls, accepted
    /// manifests and channel changes do.
    /// Returns true only when the state file was actually saved,
    /// so callers never claim a persisted install/rollback that
    /// failed to record.
    fn persist(&mut self) -> bool {
        if self.state_blocked {
            self.status = "Store state file is malformed; refusing to overwrite it.".into();
            return false;
        }
        self.state.channel = self.channel.clone();
        match save_state(&self.home.clone(), &self.state) {
            Ok(_) => {
                self.persisted = true;
                true
            }
            Err(e) => {
                self.status = format!("Could not save store state: {e}");
                false
            }
        }
    }

    fn set_channel(&mut self, channel: Channel) {
        // A channel switch can invalidate the rollback candidate;
        // consent never carries across it.
        self.rollback_consent = None;
        self.channel = channel;
        self.status = format!("Update channel policy: {}", self.channel.name());
        if self.persisted {
            self.persist();
        }
    }

    /// Persist a policy mutation the same way channel changes
    /// persist: only once a real state file exists, so preview
    /// policy never creates one. Returns the honesty suffix.
    fn policy_changed(&mut self, what: String) {
        if self.persisted {
            if self.persist() {
                self.status = what;
            }
        } else {
            self.status = format!("{what} (preview only; not persisted)");
        }
    }

    fn policy_guard(&mut self) -> bool {
        if self.policy_demo || self.rollout_demo || self.security_demo {
            self.status =
                "Demo policy preview (in-memory only): policy changes are disabled here and nothing was persisted"
                    .into();
            return false;
        }
        if self.state_blocked {
            self.status =
                "Store state file is malformed; refusing to change update policy until it is fixed"
                    .into();
            return false;
        }
        true
    }

    /// Pin the selected app at its installed version: offers
    /// beyond the pin are held by policy evaluation.
    fn pin_selected(&mut self) {
        if !self.policy_guard() {
            return;
        }
        let id = self.selected.clone();
        let Some(installed) = self
            .store
            .state(&id)
            .installed_version()
            .cloned()
            .or_else(|| self.state.installed.get(&id).cloned())
        else {
            self.status = format!("Pin refused: {id} is not installed, nothing to pin at");
            return;
        };
        if self.state.pinned.get(&id) == Some(&installed) {
            self.state.clear_pin_at(&id, now_unix());
            self.policy_changed(format!("Pin removed for {id}; updates offered normally"));
        } else {
            self.state.set_pin_at(&id, installed.clone(), now_unix());
            self.policy_changed(format!(
                "Pinned {id} at v{installed}; offers beyond the pin will be held"
            ));
        }
    }

    /// Skip exactly the update version currently offered for the
    /// selected app; a later version is offered normally.
    fn skip_selected_offer(&mut self) {
        if !self.policy_guard() {
            return;
        }
        let id = self.selected.clone();
        let available = match self.store.state(&id) {
            InstallState::UpdateAvailable { available, .. } => Some(available.clone()),
            _ => self
                .remote_manifest
                .as_ref()
                .and_then(|m| m.entry(&id))
                .filter(|e| {
                    self.state
                        .installed
                        .get(&id)
                        .is_some_and(|installed| e.version > *installed)
                })
                .map(|e| e.version.clone()),
        };
        let Some(available) = available else {
            self.status = format!("Skip refused: no update is offered for {id} right now");
            return;
        };
        if self.state.skipped.get(&id) == Some(&available) {
            self.state.clear_skip_at(&id, now_unix());
            self.policy_changed(format!("Skip removed for {id} v{available}"));
        } else {
            self.state
                .skip_version_at(&id, available.clone(), now_unix());
            self.policy_changed(format!(
                "Skipped {id} v{available}; a later version will be offered normally"
            ));
        }
    }

    /// Toggle the global 7-day update hold.
    fn toggle_hold(&mut self) {
        if !self.policy_guard() {
            return;
        }
        let now = now_unix();
        if self.state.hold_active(now) {
            self.state.clear_hold_at(now);
            self.policy_changed("Update hold cleared; offers evaluated normally".into());
        } else {
            self.state.hold_updates(now, 7);
            self.policy_changed(
                "Updates held for 7 days; verified offers will be shown as held, not installed"
                    .into(),
            );
        }
    }

    fn clear_policy(&mut self) {
        if !self.policy_guard() {
            return;
        }
        let n = self.state.clear_update_policy_at(now_unix());
        if n == 0 {
            self.status = "No pin, skip, or hold to clear".into();
        } else {
            self.policy_changed(format!(
                "Cleared update policy ({n} pin/skip/hold entr{} removed)",
                if n == 1 { "y" } else { "ies" }
            ));
        }
    }

    /// Split verified offers into (offered, held) under the
    /// persisted pin/skip/hold policy and the manifest's
    /// staged-rollout wave at `now`. A partial wave needs a
    /// stable bucket: the device id is generated on first use
    /// and, for a real state file, persisted immediately so the
    /// bucket cannot change between checks. Preview/demo ids
    /// stay in memory and create no state file. The id is only
    /// ever used locally; it is never sent anywhere.
    fn policy_filtered_offers(
        &mut self,
        manifest: &Manifest,
        offers: &[UpdateOffer],
        now: i64,
    ) -> (Vec<UpdateOffer>, Vec<(UpdateOffer, OfferDecision)>) {
        if manifest.effective_rollout_percent() < 100 && self.state.device_id.is_none() {
            self.state.ensure_device_id();
            if self.persisted {
                self.persist();
            }
        }
        let mut policy = self.state.update_policy_for_manifest(manifest);
        policy.channel = self.channel.clone();
        let evaluated = evaluate_offers(offers, &Channel::parse(&manifest.channel), &policy, now);
        let mut offered = Vec::new();
        let mut held = Vec::new();
        for (offer, decision) in evaluated {
            if decision.is_offer() {
                offered.push(offer);
            } else {
                held.push((offer, decision));
            }
        }
        (offered, held)
    }

    fn visible(&self) -> Vec<&AppEntry> {
        match self.view {
            View::Home | View::Detail => self.catalog.search(&self.query, self.category),
            View::Updates => self
                .catalog
                .apps
                .iter()
                .filter(|a| {
                    matches!(
                        self.store.state(&a.id),
                        InstallState::UpdateAvailable { .. }
                    )
                })
                .collect(),
            View::Library => self
                .catalog
                .apps
                .iter()
                .filter(|a| self.store.state(&a.id).installed_version().is_some())
                .collect(),
        }
    }

    fn scroll_by(&mut self, rows: i32) {
        if self.channel_dialog || self.batch_dialog || self.view == View::Detail {
            return;
        }
        self.scroll_rows = if rows >= 0 {
            self.scroll_rows.saturating_add(rows as usize)
        } else {
            self.scroll_rows
                .saturating_sub(rows.unsigned_abs() as usize)
        };
    }

    /// Set the search query, bounded and control-free, and reset
    /// scrolling so matches are never hidden below the fold.
    fn set_query(&mut self, query: String) {
        self.query = query
            .chars()
            .filter(|c| !c.is_control() && !is_format_char(*c))
            .take(128)
            .collect();
        self.scroll_rows = 0;
    }

    fn view_id(view: View) -> &'static str {
        match view {
            View::Home => "nav:home",
            View::Updates => "nav:updates",
            View::Library => "nav:library",
            View::Detail => "nav:home",
        }
    }

    /// Accessible name for a card/row: name, category, version,
    /// availability, install state and tagline.
    fn t(&self, key: &'static str) -> &'static str {
        tr(self.locale, key)
    }

    fn card_label(&self, entry: &AppEntry) -> String {
        format!(
            "{}, {}, {}, {}, {}. {}",
            entry.name,
            category_label(self.locale, Some(entry.category)),
            entry.version_label(),
            availability_label(self.locale, entry.availability),
            self.store.state(&entry.id).chip_label(),
            entry.tagline
        )
    }

    /// Accessible name for the primary action button, naming the
    /// app it acts on (the painted label alone is ambiguous).
    fn action_semantic_label(&self, entry: &AppEntry) -> String {
        let state = self.store.state(&entry.id);
        let (label, _) = action_label(self.locale, &state, entry);
        match state {
            InstallState::NotInstalled if entry.installable() => {
                format!("{label} {}", entry.name)
            }
            InstallState::UpdateAvailable { .. }
            | InstallState::Failed {
                retryable: true, ..
            } => {
                format!("{label} {}", entry.name)
            }
            InstallState::Downloading { .. } | InstallState::Queued { .. } => {
                format!("{label}: {}", entry.name)
            }
            InstallState::Installed { .. } | InstallState::NotInstalled => {
                format!("{}: {label}", entry.name)
            }
            _ => format!("{}: {label}", entry.name),
        }
    }

    /// Register every control with name/role/state in Tab order.
    /// The channel dialog is modal: only its own controls
    /// register, over a disabled Dialog node for the surface.
    fn register_hits(&mut self, w: f32, h: f32) {
        self.hits.clear();
        if self.artifact_dialog {
            let d = artifact_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "artifact-dialog",
                HitMeta::button(self.t("artifact_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 76.0),
                "artifact-summary",
                HitMeta::button(format!(
                    "{} {}",
                    self.artifact_manifest_line(),
                    self.t("artifact_note")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let (candidates, _total) = self.artifact_candidates();
            for (i, rect) in artifact_picker_rects(d, candidates.len())
                .into_iter()
                .enumerate()
            {
                let path = &candidates[i];
                self.hits.push_semantic(
                    rect,
                    format!("artifact-pick:{i}"),
                    HitMeta::button(format!("Pick artifact file {path}"))
                        .role(ui::Role::ListItem)
                        .group(self.t("artifact_path_label"))
                        .selected(path == self.artifact_path.trim()),
                );
            }
            self.hits.push_semantic(
                artifact_field_rect(d),
                "artifact-path",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("artifact_path_label"),
                    self.artifact_path
                ))
                .role(ui::Role::TextField),
            );
            if !self.artifact_note.is_empty() {
                self.hits.push_semantic(
                    Rect::new(d.x() + 24.0, d.bottom() - 118.0, d.width() - 48.0, 52.0),
                    "artifact-note",
                    HitMeta::button(self.artifact_note.clone())
                        .role(ui::Role::Label)
                        .disabled(true),
                );
            }
            let rects = artifact_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "artifact-verify",
                HitMeta::button(self.t("artifact_verify")),
            );
            self.hits.push_semantic(
                rects[1],
                "artifact-confirm",
                HitMeta::button(self.t("artifact_confirm"))
                    .disabled(self.artifact_pending.is_none()),
            );
            self.hits.push_semantic(
                rects[2],
                "artifact-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.updates_dialog {
            let d = updates_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "updates-dialog",
                HitMeta::button(self.t("updates_plan_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (d.height() - 130.0).max(24.0),
                ),
                "updates-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("updates_plan_title"),
                    self.updates_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            self.hits.push_semantic(
                updates_close_rect(d),
                "updates-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.library_dialog {
            let d = library_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "library-dialog",
                HitMeta::button(self.t("library_detail_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (d.height() - 130.0).max(24.0),
                ),
                "library-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("library_detail_title"),
                    self.library_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let (reclaim, close) = library_button_rects(d);
            let reclaim_label = if self.reclaim_armed {
                self.t("confirm_reclaim").to_string()
            } else {
                match &self.library_audit {
                    Some(a) if a.reclaimable_bytes > 0 => {
                        format!("Reclaim {}", format_bytes(a.reclaimable_bytes))
                    }
                    _ => self.t("reclaim_space").to_string(),
                }
            };
            self.hits
                .push_semantic(reclaim, "library-reclaim", HitMeta::button(reclaim_label));
            self.hits.push_semantic(
                close,
                "library-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.reviews_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "reviews-dialog",
                HitMeta::button(self.t("reviews_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "reviews-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("reviews_title"),
                    self.reviews_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "reviews-submit",
                HitMeta::button(self.t("reviews_submit")),
            );
            self.hits.push_semantic(
                rects[1],
                "reviews-approve",
                HitMeta::button(self.t("reviews_approve")),
            );
            self.hits.push_semantic(
                rects[2],
                "reviews-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.queue_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "queue-dialog",
                HitMeta::button(self.t("queue_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "queue-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("queue_title"),
                    self.queue_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "queue-enqueue",
                HitMeta::button(self.t("queue_enqueue")),
            );
            self.hits.push_semantic(
                rects[1],
                "queue-pause-resume",
                HitMeta::button(self.t("queue_pause_resume")),
            );
            self.hits.push_semantic(
                rects[2],
                "queue-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.storage_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "storage-dialog",
                HitMeta::button(self.t("storage_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "storage-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("storage_title"),
                    self.storage_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "storage-record",
                HitMeta::button(self.t("storage_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "storage-plan",
                HitMeta::button(self.t("storage_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "storage-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.gift_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "gift-dialog",
                HitMeta::button(self.t("gift_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "gift-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("gift_title"),
                    self.gift_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "gift-validate",
                HitMeta::button(self.t("gift_validate")),
            );
            self.hits
                .push_semantic(rects[1], "gift-plan", HitMeta::button(self.t("gift_plan")));
            self.hits.push_semantic(
                rects[2],
                "gift-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.sharing_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "sharing-dialog",
                HitMeta::button(self.t("sharing_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "sharing-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("sharing_title"),
                    self.sharing_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "sharing-record",
                HitMeta::button(self.t("sharing_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "sharing-plan",
                HitMeta::button(self.t("sharing_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "sharing-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.bundles_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "bundles-dialog",
                HitMeta::button(self.t("bundles_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "bundles-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("bundles_title"),
                    self.bundles_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "bundles-quote",
                HitMeta::button(self.t("bundles_quote")),
            );
            self.hits.push_semantic(
                rects[1],
                "bundles-plan",
                HitMeta::button(self.t("bundles_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "bundles-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.price_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "price-dialog",
                HitMeta::button(self.t("price_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "price-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("price_title"),
                    self.price_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "price-record",
                HitMeta::button(self.t("price_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "price-plan",
                HitMeta::button(self.t("price_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "price-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.media_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "media-dialog",
                HitMeta::button(self.t("detail_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "media-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("detail_title"),
                    self.media_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "media-record",
                HitMeta::button(self.t("detail_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "media-plan",
                HitMeta::button(self.t("detail_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "media-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.compat_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "compat-dialog",
                HitMeta::button(self.t("compat_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "compat-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("compat_title"),
                    self.compat_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "compat-record",
                HitMeta::button(self.t("compat_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "compat-plan",
                HitMeta::button(self.t("compat_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "compat-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }

        if self.editorial_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "editorial-dialog",
                HitMeta::button(self.t("editorial_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "editorial-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("editorial_title"),
                    self.editorial_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "editorial-record",
                HitMeta::button(self.t("editorial_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "editorial-plan",
                HitMeta::button(self.t("editorial_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "editorial-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.parental_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "parental-dialog",
                HitMeta::button(self.t("parental_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "parental-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("parental_title"),
                    self.parental_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "parental-record",
                HitMeta::button(self.t("parental_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "parental-plan",
                HitMeta::button(self.t("parental_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "parental-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.preorder_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "preorder-dialog",
                HitMeta::button(self.t("preorder_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "preorder-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("preorder_title"),
                    self.preorder_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "preorder-record",
                HitMeta::button(self.t("preorder_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "preorder-plan",
                HitMeta::button(self.t("preorder_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "preorder-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.addons_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "addons-dialog",
                HitMeta::button(self.t("addons_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "addons-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("addons_title"),
                    self.addons_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "addons-record",
                HitMeta::button(self.t("addons_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "addons-plan",
                HitMeta::button(self.t("addons_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "addons-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.notes_diff_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "notes-diff-dialog",
                HitMeta::button(self.t("notes_diff_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "notes-diff-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("notes_diff_title"),
                    self.notes_diff_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "notes-diff-record",
                HitMeta::button(self.t("notes_diff_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "notes-diff-plan",
                HitMeta::button(self.t("notes_diff_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "notes-diff-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.grants_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "grants-dialog",
                HitMeta::button(self.t("grants_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "grants-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("grants_title"),
                    self.grants_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "grants-record",
                HitMeta::button(self.t("grants_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "grants-plan",
                HitMeta::button(self.t("grants_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "grants-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.responses_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "responses-dialog",
                HitMeta::button(self.t("responses_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "responses-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("responses_title"),
                    self.responses_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "responses-record",
                HitMeta::button(self.t("responses_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "responses-plan",
                HitMeta::button(self.t("responses_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "responses-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.facets_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "facets-dialog",
                HitMeta::button(self.t("facets_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "facets-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("facets_title"),
                    self.facets_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "facets-record",
                HitMeta::button(self.t("facets_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "facets-plan",
                HitMeta::button(self.t("facets_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "facets-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.bundle_depth_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "bundle-depth-dialog",
                HitMeta::button(self.t("bundle_depth_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "bundle-depth-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("bundle_depth_title"),
                    self.bundle_depth_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "bundle-depth-record",
                HitMeta::button(self.t("bundle_depth_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "bundle-depth-plan",
                HitMeta::button(self.t("bundle_depth_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "bundle-depth-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.region_pricing_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "region-dialog",
                HitMeta::button(self.t("region_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "region-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("region_title"),
                    self.region_pricing_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "region-record",
                HitMeta::button(self.t("region_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "region-plan",
                HitMeta::button(self.t("region_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "region-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.subscriptions_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "subs-dialog",
                HitMeta::button(self.t("subs_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "subs-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("subs_title"),
                    self.subscriptions_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "subs-record",
                HitMeta::button(self.t("subs_record")),
            );
            self.hits
                .push_semantic(rects[1], "subs-plan", HitMeta::button(self.t("subs_plan")));
            self.hits.push_semantic(
                rects[2],
                "subs-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.update_scheduling_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "upd-sched-dialog",
                HitMeta::button(self.t("upd_sched_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "upd-sched-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("upd_sched_title"),
                    self.update_scheduling_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "upd-sched-record",
                HitMeta::button(self.t("upd_sched_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "upd-sched-plan",
                HitMeta::button(self.t("upd_sched_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "upd-sched-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.download_history_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "dl-hist-dialog",
                HitMeta::button(self.t("dl_hist_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "dl-hist-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("dl_hist_title"),
                    self.download_history_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "dl-hist-record",
                HitMeta::button(self.t("dl_hist_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "dl-hist-plan",
                HitMeta::button(self.t("dl_hist_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "dl-hist-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.ratings_histogram_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "ratings-hist-dialog",
                HitMeta::button(self.t("ratings_hist_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "ratings-hist-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("ratings_hist_title"),
                    self.ratings_histogram_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "ratings-hist-record",
                HitMeta::button(self.t("ratings_hist_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "ratings-hist-plan",
                HitMeta::button(self.t("ratings_hist_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "ratings-hist-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.developer_verification_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "dev-verif-dialog",
                HitMeta::button(self.t("dev_verif_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "dev-verif-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("dev_verif_title"),
                    self.developer_verification_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "dev-verif-record",
                HitMeta::button(self.t("dev_verif_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "dev-verif-plan",
                HitMeta::button(self.t("dev_verif_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "dev-verif-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.family_approvals_dialog {
            let d = lines_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "family-approvals-dialog",
                HitMeta::button(self.t("fam_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 330.0),
                "family-approvals-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("fam_title"),
                    self.family_approvals_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let rects = lines_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "family-approvals-record",
                HitMeta::button(self.t("fam_record")),
            );
            self.hits.push_semantic(
                rects[1],
                "family-approvals-plan",
                HitMeta::button(self.t("fam_plan")),
            );
            self.hits.push_semantic(
                rects[2],
                "family-approvals-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.wishlist_dialog {
            let d = picker_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "wishlist-dialog",
                HitMeta::button(self.t("wishlist_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 56.0, d.width() - 48.0, 64.0),
                "wishlist-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("wishlist_title"),
                    self.wishlist_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            for (i, (id, label)) in self.wishlist_candidates().iter().take(8).enumerate() {
                let rect = picker_row_rect(d, i);
                let wished = self.wishlist.contains(id);
                self.hits.push_semantic(
                    rect,
                    format!("wishlist-toggle:{id}"),
                    HitMeta::button(format!("{} {label}", if wished { "[x]" } else { "[ ]" }))
                        .selected(wished),
                );
            }
            let rects = picker_button_rects(d);
            self.hits.push_semantic(
                rects[0],
                "wishlist-collection",
                HitMeta::button(
                    self.t("wishlist_collection")
                        .replace("{name}", &self.wishlist_collection),
                ),
            );
            self.hits.push_semantic(
                rects[3],
                "wishlist-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.batch_dialog {
            let d = batch_dialog_rect(w, h);
            self.hits.push_semantic(
                d,
                "batch-dialog",
                HitMeta::button(self.t("batch_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            for (mode, id, key, r) in batch_mode_buttons(self, w, h) {
                self.hits.push_semantic(
                    r,
                    id,
                    HitMeta::button(self.t(key))
                        .role(ui::Role::RadioButton)
                        .group(self.t("batch_title"))
                        .selected(self.batch_mode == mode)
                        .checked(self.batch_mode == mode),
                );
            }
            self.hits.push_semantic(
                Rect::new(d.x() + 24.0, d.y() + 106.0, d.width() - 48.0, 58.0),
                "batch-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("batch_title"),
                    self.batch_summary()
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            for (id, key, value, r) in batch_fields(self, w, h) {
                let label = if value.is_empty() {
                    self.t(key).to_string()
                } else {
                    format!("{}: {}", self.t(key), value)
                };
                self.hits
                    .push_semantic(r, id, HitMeta::button(label).role(ui::Role::TextField));
            }
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 414.0,
                    d.width() - 48.0,
                    (d.bottom() - 72.0 - (d.y() + 414.0)).max(24.0),
                ),
                "batch-note",
                HitMeta::button(format!("Batch result: {}", self.batch_note))
                    .role(ui::Role::Label)
                    .disabled(true),
            );
            let (plan_btn, execute_btn, recover_btn, close_btn) = batch_buttons(w, h);
            self.hits.push_semantic(
                plan_btn,
                "batch-plan",
                HitMeta::button(self.t("batch_plan")),
            );
            self.hits.push_semantic(
                execute_btn,
                "batch-execute",
                HitMeta::button(self.batch_execute_label()),
            );
            self.hits.push_semantic(
                recover_btn,
                "batch-recover",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("batch_recover"),
                    self.pending_journal_label()
                )),
            );
            self.hits.push_semantic(
                close_btn,
                "batch-close",
                HitMeta::button(self.t("close")).shortcut("Esc"),
            );
            return;
        }
        if self.host_dialog {
            let d = host_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "host-dialog",
                HitMeta::button(self.t("host_title"))
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (d.height() - 130.0).max(24.0),
                ),
                "host-summary",
                HitMeta::button(format!(
                    "{}: {}",
                    self.t("host_title"),
                    self.host_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            let (refresh, close) = host_button_rects(d);
            self.hits.push_semantic(
                refresh,
                "host-refresh",
                HitMeta::button(self.t("host_refresh")),
            );
            self.hits.push_semantic(
                close,
                "host-close",
                HitMeta::button(self.t("host_close")).shortcut("Esc"),
            );
            return;
        }
        if self.channel_dialog {
            let d = channel_dialog_rect(self, w, h);
            self.hits.push_semantic(
                d,
                "channel-dialog",
                HitMeta::button("Update channel dialog")
                    .role(ui::Role::Dialog)
                    .disabled(true),
            );
            let controls = rollback_controls(self, w, h);
            let lines_bottom = if controls.is_some() {
                d.bottom() - 190.0
            } else {
                d.bottom() - 76.0
            };
            self.hits.push_semantic(
                Rect::new(
                    d.x() + 24.0,
                    d.y() + 56.0,
                    d.width() - 48.0,
                    (lines_bottom - (d.y() + 56.0)).max(24.0),
                ),
                "channel-summary",
                HitMeta::button(format!(
                    "Update channel: {}",
                    self.channel_lines().join("; ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            if let (
                Some((confirm_row, data_row, execute_btn)),
                Some(RollbackOffer::Eligible {
                    app_id, from, to, ..
                }),
            ) = (controls, self.rollback_offer())
            {
                let (confirmed, data_ack) = self.rollback_consent_flags(&app_id, &from, &to);
                self.hits.push_semantic(
                    confirm_row,
                    "rollback-confirm",
                    HitMeta::button(format!(
                        "I confirm rolling back {app_id} from v{from} to v{to}"
                    ))
                    .role(ui::Role::CheckBox)
                    .checked(confirmed),
                );
                self.hits.push_semantic(
                    data_row,
                    "rollback-data",
                    HitMeta::button(format!(
                        "I understand v{to} may not read data written by v{from}; I have backed up app data"
                    ))
                    .role(ui::Role::CheckBox)
                    .checked(data_ack),
                );
                // Stays enabled before both acknowledgements so
                // activating it explains what is missing, exactly
                // as the pointer path always has.
                self.hits.push_semantic(
                    execute_btn,
                    "rollback-execute",
                    HitMeta::button(if self.rollback_demo {
                        format!("Roll back to v{to} (preview only)")
                    } else {
                        format!("Roll back to v{to}")
                    }),
                );
            }
            // Round-11 pin/skip/hold policy row (above the
            // channel row): registered like every other
            // dialog control so pointer, keyboard and AT all
            // route through `activate`.
            for (action, label, active, r) in policy_buttons(self, w, h) {
                let (id, name) = match action {
                    PolicyAction::Pin => ("policy-pin", format!("{label} ({})", self.selected)),
                    PolicyAction::Skip => ("policy-skip", format!("{label} for {}", self.selected)),
                    PolicyAction::Hold => ("policy-hold", label.clone()),
                    PolicyAction::Clear => ("policy-clear", label.clone()),
                };
                self.hits
                    .push_semantic(r, id, HitMeta::button(name).checked(active));
            }
            for (ch, r) in channel_buttons(self, w, h) {
                self.hits.push_semantic(
                    r,
                    format!("channel:{}", ch.name()),
                    HitMeta::button(format!("{} update channel", ch.name()))
                        .role(ui::Role::RadioButton)
                        .group("Update channel")
                        .selected(ch == self.channel)
                        .checked(ch == self.channel),
                );
            }
            self.hits.push_semantic(
                Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
                "channel-close",
                HitMeta::button("Close update channel").shortcut("Esc"),
            );
            return;
        }
        let lay = layout(self, w, h);
        let search_label = if self.query.is_empty() {
            self.t("search_hint").to_string()
        } else {
            format!("{}, {}", self.t("search_hint"), self.query)
        };
        self.hits.push_semantic(
            lay.search,
            "search",
            HitMeta::button(search_label)
                .role(ui::Role::TextField)
                .access_key('f')
                .shortcut("Ctrl+F"),
        );
        for (view, rect) in &lay.nav_items {
            let label = match view {
                View::Home | View::Detail => self.t("nav_home").to_string(),
                View::Updates => {
                    let n = self.store.updates_pending();
                    if n > 0 {
                        format!("{}, {n} {}", self.t("nav_updates"), self.t("pending"))
                    } else {
                        self.t("nav_updates").to_string()
                    }
                }
                View::Library => self.t("nav_library").to_string(),
            };
            let active = self.view == *view || (self.view == View::Detail && *view == View::Home);
            self.hits.push_semantic(
                *rect,
                Self::view_id(*view),
                HitMeta::button(label)
                    .role(ui::Role::ListItem)
                    .group("Store views")
                    .selected(active),
            );
        }
        for (category, rect) in &lay.category_items {
            let id = match category {
                None => "category:all",
                Some(Category::Files) => "category:files",
                Some(Category::System) => "category:system",
                Some(Category::Developer) => "category:developer",
                Some(Category::Productivity) => "category:productivity",
                Some(Category::Suite) => "category:suite",
            };
            let label = category_label(self.locale, *category);
            self.hits.push_semantic(
                *rect,
                id,
                HitMeta::button(format!("Category: {label}"))
                    .role(ui::Role::ListItem)
                    .group(self.t("categories"))
                    .selected(self.category == *category),
            );
        }
        if let Some(rect) = lay.scroll_up {
            self.hits.push_semantic(
                rect,
                "scroll-up",
                HitMeta::button(format!(
                    "Scroll up (showing {} to {} of {})",
                    lay.scroll_range.0, lay.scroll_range.1, lay.scroll_range.2
                ))
                .disabled(self.scroll_rows == 0),
            );
        }
        if let Some(rect) = lay.scroll_down {
            self.hits.push_semantic(
                rect,
                "scroll-down",
                HitMeta::button(format!(
                    "Scroll down (showing {} to {} of {})",
                    lay.scroll_range.0, lay.scroll_range.1, lay.scroll_range.2
                ))
                .disabled(lay.scroll_range.1 >= lay.scroll_range.2),
            );
        }
        let cx = NAV_W + 20.0;
        let cw = w - cx - 20.0;
        match self.view {
            View::Detail => {
                if let Some(back) = lay.back {
                    self.hits.push_semantic(
                        back,
                        "detail-back",
                        HitMeta::button("Back to suite apps")
                            .access_key('b')
                            .shortcut("Esc"),
                    );
                }
                if let Some(entry) = self.catalog.get(&self.selected).cloned() {
                    let state = self.store.state(&entry.id);
                    let header = Rect::new(cx, top_h() + 58.0, cw, 196.0);
                    self.hits.push_semantic(
                        header,
                        "detail-summary",
                        HitMeta::button(format!(
                            "{}, {}, {}, {}, {}, {}",
                            entry.name,
                            entry.publisher,
                            entry.category.label(),
                            entry.version_label(),
                            entry.availability.label(),
                            state.chip_label()
                        ))
                        .role(ui::Role::Label)
                        .disabled(true),
                    );
                    if let Some(btn) = lay.detail_action {
                        self.hits.push_semantic(
                            btn,
                            "detail-action",
                            HitMeta::button(self.action_semantic_label(&entry)),
                        );
                    }
                    // Only registered while painted: the legacy
                    // invisible uninstall click target is gone.
                    if state.installed_version().is_some() && !state.is_busy() {
                        if let Some(btn) = lay.detail_uninstall {
                            self.hits.push_semantic(
                                btn,
                                "detail-uninstall",
                                HitMeta::button(format!("Uninstall {}", entry.name)),
                            );
                        }
                    }
                    if let Some(btn) = lay.detail_wishlist {
                        self.hits.push_semantic(
                            btn,
                            "wishlist-open",
                            HitMeta::button(format!("{} {}", self.t("wishlist_open"), entry.name))
                                .access_key('w'),
                        );
                    }
                    if let Some(btn) = lay.detail_reviews {
                        self.hits.push_semantic(
                            btn,
                            "reviews-open",
                            HitMeta::button(format!("{} {}", self.t("reviews_open"), entry.name)),
                        );
                    }
                    if let Some(btn) = lay.detail_queue {
                        self.hits.push_semantic(
                            btn,
                            "queue-open",
                            HitMeta::button(self.t("queue_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_storage {
                        self.hits.push_semantic(
                            btn,
                            "storage-open",
                            HitMeta::button(self.t("storage_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_gift {
                        self.hits.push_semantic(
                            btn,
                            "gift-open",
                            HitMeta::button(self.t("gift_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_sharing {
                        self.hits.push_semantic(
                            btn,
                            "sharing-open",
                            HitMeta::button(self.t("sharing_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_bundles {
                        self.hits.push_semantic(
                            btn,
                            "bundles-open",
                            HitMeta::button(self.t("bundles_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_price {
                        self.hits.push_semantic(
                            btn,
                            "price-open",
                            HitMeta::button(self.t("price_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_media {
                        self.hits.push_semantic(
                            btn,
                            "media-open",
                            HitMeta::button(self.t("detail_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_compat {
                        self.hits.push_semantic(
                            btn,
                            "compat-open",
                            HitMeta::button(self.t("compat_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_editorial {
                        self.hits.push_semantic(
                            btn,
                            "editorial-open",
                            HitMeta::button(self.t("editorial_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_parental {
                        self.hits.push_semantic(
                            btn,
                            "parental-open",
                            HitMeta::button(self.t("parental_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_preorder {
                        self.hits.push_semantic(
                            btn,
                            "preorder-open",
                            HitMeta::button(self.t("preorder_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_addons {
                        self.hits.push_semantic(
                            btn,
                            "addons-open",
                            HitMeta::button(self.t("addons_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_notes_diff {
                        self.hits.push_semantic(
                            btn,
                            "notes-diff-open",
                            HitMeta::button(self.t("notes_diff_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_grants {
                        self.hits.push_semantic(
                            btn,
                            "grants-open",
                            HitMeta::button(self.t("grants_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_responses {
                        self.hits.push_semantic(
                            btn,
                            "responses-open",
                            HitMeta::button(self.t("responses_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_facets {
                        self.hits.push_semantic(
                            btn,
                            "facets-open",
                            HitMeta::button(self.t("facets_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_bundle_depth {
                        self.hits.push_semantic(
                            btn,
                            "bundle-depth-open",
                            HitMeta::button(self.t("bundle_depth_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_region_pricing {
                        self.hits.push_semantic(
                            btn,
                            "region-open",
                            HitMeta::button(self.t("region_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_subscriptions {
                        self.hits.push_semantic(
                            btn,
                            "subs-open",
                            HitMeta::button(self.t("subs_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_family_approvals {
                        self.hits.push_semantic(
                            btn,
                            "family-approvals-open",
                            HitMeta::button(self.t("fam_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_update_scheduling {
                        self.hits.push_semantic(
                            btn,
                            "upd-sched-open",
                            HitMeta::button(self.t("upd_sched_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_download_history {
                        self.hits.push_semantic(
                            btn,
                            "dl-hist-open",
                            HitMeta::button(self.t("dl_hist_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_ratings_histogram {
                        self.hits.push_semantic(
                            btn,
                            "ratings-hist-open",
                            HitMeta::button(self.t("ratings_hist_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_developer_verification {
                        self.hits.push_semantic(
                            btn,
                            "dev-verif-open",
                            HitMeta::button(self.t("dev_verif_open")),
                        );
                    }
                    if let Some(btn) = lay.detail_artifact {
                        self.hits.push_semantic(
                            btn,
                            "artifact-open",
                            HitMeta::button(format!("{} {}", self.t("artifact_open"), entry.name))
                                .access_key('f'),
                        );
                    }
                    self.hits.push_semantic(
                        Rect::new(cx, header.bottom() + 16.0, (cw - 280.0).max(80.0), 220.0),
                        "detail-about",
                        HitMeta::button(format!("About {}: {}", entry.name, entry.description))
                            .role(ui::Role::Label)
                            .disabled(true),
                    );
                    let facts = Rect::new(cx + cw - 252.0, header.bottom() + 16.0, 252.0, 430.0);
                    if facts.bottom() < h - status_h() {
                        self.hits.push_semantic(
                            facts,
                            "detail-facts",
                            HitMeta::button(format!(
                                "Version {}, download size {}, license {}, platforms {}, app ID {}, offline bundle: {}, signed relations: {}",
                                entry.version_label(),
                                entry.size_label(),
                                entry.license,
                                entry.platforms.join(", "),
                                entry.id,
                                offline_bundle_detail(self, &entry.id),
                                signed_relations_detail(self, &entry.id)
                            ))
                            .role(ui::Role::Label)
                            .disabled(true),
                        );
                    }
                }
            }
            View::Home | View::Updates | View::Library => {
                if let Some(btn) = lay.channel_btn {
                    self.hits.push_semantic(
                        btn,
                        "channel-open",
                        HitMeta::button(format!(
                            "Update channel, currently {}",
                            self.channel.name()
                        ))
                        .access_key('u'),
                    );
                }
                if let Some(btn) = lay.host_btn {
                    self.hits.push_semantic(
                        btn,
                        "host-open",
                        HitMeta::button(self.t("host_title")).access_key('h'),
                    );
                }
                if let Some(btn) = lay.updates_btn {
                    self.hits.push_semantic(
                        btn,
                        "updates-open",
                        HitMeta::button(self.t("updates_plan_open")).access_key('p'),
                    );
                }
                if let Some(btn) = lay.check_updates {
                    self.hits.push_semantic(
                        btn,
                        "check-updates",
                        HitMeta::button(if self.checking {
                            self.t("checking_updates")
                        } else {
                            self.t("check_updates")
                        })
                        .access_key('c')
                        .disabled(self.checking),
                    );
                }
                if let Some(btn) = lay.audit_btn {
                    self.hits.push_semantic(
                        btn,
                        "library-open",
                        HitMeta::button(self.t("library_detail_open")).access_key('a'),
                    );
                }
                if let Some(btn) = lay.batch_btn {
                    self.hits.push_semantic(
                        btn,
                        "batch-open",
                        HitMeta::button(self.t("batch_open")).access_key('b'),
                    );
                }
                if let Some(btn) = lay.verify_btn {
                    self.hits.push_semantic(
                        btn,
                        "verify-library",
                        HitMeta::button(self.t("verify_library")),
                    );
                }
                if let Some(btn) = lay.reclaim_btn {
                    let label = if self.reclaim_armed {
                        self.t("confirm_reclaim").to_string()
                    } else {
                        match &self.library_audit {
                            Some(a) if a.reclaimable_bytes > 0 => {
                                format!("Reclaim {}", format_bytes(a.reclaimable_bytes))
                            }
                            _ => self.t("reclaim_space").to_string(),
                        }
                    };
                    self.hits
                        .push_semantic(btn, "reclaim-library", HitMeta::button(label));
                }
                for (id, btn) in &lay.portability_btns {
                    let label = match *id {
                        "portability-export" => "Export store state bundle".to_string(),
                        "portability-import" => "Preview state bundle import".to_string(),
                        _ if self.import_armed => "Apply previewed import".to_string(),
                        _ => "Apply import (preview first)".to_string(),
                    };
                    self.hits.push_semantic(*btn, *id, HitMeta::button(label));
                }
                if self.view == View::Library {
                    if let Some(note) = &self.portability_note {
                        let panel = portability_panel_rect(self, cx, cw);
                        self.hits.push_semantic(
                            Rect::new(panel.origin.x, panel.origin.y, panel.size.width, 40.0),
                            "portability-note",
                            HitMeta::button(format!("State portability: {note}"))
                                .role(ui::Role::Label)
                                .disabled(true),
                        );
                    }
                    if let Some(audit) = &self.library_audit {
                        self.hits.push_semantic(
                            Rect::new(cx, top_h() + 58.0, cw, audit_panel_h(self) - 14.0),
                            "library-audit",
                            HitMeta::button(format!(
                                "Library integrity audit: {}",
                                audit.summary()
                            ))
                            .role(ui::Role::Label)
                            .disabled(true),
                        );
                    }
                }
                if lay.cards.is_empty() {
                    let empty = match self.view {
                        View::Home => match self.category {
                            Some(c) => format!(
                                "No {} apps match your search. Clear the search or pick All apps.",
                                c.label()
                            ),
                            None => "No suite apps match your search.".to_string(),
                        },
                        View::Updates => {
                            if self.remote_config.is_some() {
                                self.t("up_to_date").into()
                            } else {
                                self.t("no_remote").into()
                            }
                        }
                        _ => self.t("nothing_installed").to_string(),
                    };
                    self.hits.push_semantic(
                        Rect::new(cx, top_h() + 58.0, cw, 40.0),
                        "empty-state",
                        HitMeta::button(empty).role(ui::Role::Label).disabled(true),
                    );
                }
                let group = match self.view {
                    View::Home => self.t("group_suite_apps"),
                    View::Updates => self.t("updates_title"),
                    _ => self.t("library_title"),
                };
                // Cards first (one roving Tab stop), then their
                // action buttons, so buttons win pointer hits
                // inside cards and Tab order stays predictable.
                for (id, card, _) in &lay.cards {
                    let Some(entry) = self.catalog.get(id) else {
                        continue;
                    };
                    self.hits.push_semantic(
                        *card,
                        format!("app:{id}"),
                        HitMeta::button(self.card_label(entry))
                            .role(ui::Role::ListItem)
                            .group(group)
                            .selected(self.selected == *id),
                    );
                }
                for (id, _, btn) in &lay.cards {
                    let Some(entry) = self.catalog.get(id) else {
                        continue;
                    };
                    self.hits.push_semantic(
                        *btn,
                        format!("app-action:{id}"),
                        HitMeta::button(self.action_semantic_label(entry)),
                    );
                }
            }
        }
        self.hits.push_semantic(
            Rect::new(
                8.0,
                h - status_h() + 2.0,
                (w - 420.0).max(80.0),
                status_h() - 4.0,
            ),
            "status",
            HitMeta::button(format!("Status: {}", self.status))
                .role(ui::Role::StatusBar)
                .disabled(true),
        );
    }

    fn sync_a11y(&mut self, w: f32, h: f32) {
        self.register_hits(w, h);
        self.a11y.sync_hits(&self.hits);
        if let Some(id) = self.pending_focus.take() {
            self.a11y.focus(&id);
        }
    }

    fn hit_disabled(&self, id: &str) -> bool {
        self.hits
            .entries()
            .find(|(_, hit_id, _)| *hit_id == id)
            .map(|(_, _, meta)| meta.disabled)
            .unwrap_or(true)
    }

    /// Registered-and-disabled (unknown ids are not refused here:
    /// a dialog opened since the last draw has no hits yet, and
    /// Escape must still close it).
    fn hit_registered_disabled(&self, id: &str) -> bool {
        self.hits
            .entries()
            .any(|(_, hit_id, meta)| hit_id == id && meta.disabled)
    }

    /// Single activation path for pointer, keyboard and AT.
    fn activate(&mut self, id: &str) {
        if self.hit_registered_disabled(id) {
            return;
        }
        match id {
            "search" => {
                // Typing filters the Home grid; bring it forward
                // so the field the user focused is the live one.
                self.view = View::Home;
            }
            "nav:home" => {
                self.view = View::Home;
                self.scroll_rows = 0;
            }
            "nav:updates" => {
                self.view = View::Updates;
                self.scroll_rows = 0;
            }
            "nav:library" => {
                self.view = View::Library;
                self.scroll_rows = 0;
            }
            "scroll-up" => self.scroll_by(-1),
            "scroll-down" => self.scroll_by(1),
            "detail-back" => {
                self.view = View::Home;
                self.pending_focus = Some(format!("app:{}", self.selected));
            }
            "detail-action" => {
                let id = self.selected.clone();
                self.primary_action(&id);
            }
            "detail-uninstall" => {
                let id = self.selected.clone();
                self.uninstall(&id);
                self.pending_focus = Some("detail-action".into());
            }
            "check-updates" => self.start_check(),
            "updates-open" => self.open_updates_dialog(),
            "updates-close" => {
                self.updates_dialog = false;
                self.pending_focus = Some("updates-open".into());
            }
            "host-open" => self.open_host_dialog(),
            "host-refresh" => {
                self.host_probe = Some(probe_real_host_conditions());
                self.status = self.t("host_open_status").to_string();
            }
            "host-close" => {
                self.host_dialog = false;
                self.pending_focus = Some("host-open".into());
            }
            "artifact-open" => self.open_artifact_dialog(),
            "artifact-close" => {
                self.artifact_dialog = false;
                self.artifact_pending = None;
                self.pending_focus = Some("artifact-open".into());
            }
            "artifact-verify" => self.artifact_verify_action(),
            "artifact-confirm" => self.artifact_confirm_action(),
            _ if id.starts_with("artifact-pick:") => {
                if let Some(i) = parse_canonical_u64(&id["artifact-pick:".len()..])
                    .and_then(|n| usize::try_from(n).ok())
                {
                    let (candidates, _) = self.artifact_candidates();
                    if let Some(path) = candidates.get(i) {
                        self.artifact_path = path.clone();
                        self.artifact_pending = None;
                        self.pending_focus = Some("artifact-path".into());
                    }
                }
            }
            "channel-open" => {
                self.open_channel_dialog();
                self.pending_focus = Some(
                    if matches!(self.rollback_offer(), Some(RollbackOffer::Eligible { .. })) {
                        "rollback-confirm".into()
                    } else {
                        format!("channel:{}", self.channel.name())
                    },
                );
            }
            "channel-close" => {
                self.close_channel_dialog();
                self.pending_focus = Some("channel-open".into());
            }
            "policy-pin" => self.pin_selected(),
            "policy-skip" => self.skip_selected_offer(),
            "policy-hold" => self.toggle_hold(),
            "policy-clear" => self.clear_policy(),
            "batch-open" => {
                self.open_batch_dialog();
                self.pending_focus = Some("batch-apps".into());
            }
            "batch-close" => {
                self.close_batch_dialog();
                self.pending_focus = Some("batch-open".into());
            }
            "batch-mode:install" => self.set_batch_mode(BatchMode::Install),
            "batch-mode:uninstall" => self.set_batch_mode(BatchMode::Uninstall),
            "batch-plan" => self.plan_batch_gui(),
            "batch-execute" => self.execute_batch_gui(),
            "batch-recover" => self.recover_batch_gui(),
            "batch-apps" | "batch-manifest" | "batch-pubkey" | "batch-artifacts" => {}
            "wishlist-open" => self.open_wishlist_dialog(),
            "wishlist-close" => {
                self.wishlist_dialog = false;
                self.pending_focus = Some("wishlist-open".into());
            }
            "wishlist-collection" => {
                let collections = ["Later", "Work", "Personal"];
                let i = collections
                    .iter()
                    .position(|c| *c == self.wishlist_collection)
                    .unwrap_or(0);
                self.wishlist_collection = collections[(i + 1) % collections.len()].to_string();
            }
            _ if id.starts_with("wishlist-toggle:") => {
                let app_id = id["wishlist-toggle:".len()..].to_string();
                self.wishlist_toggle_gui(&app_id);
            }
            "reviews-open" => self.open_reviews_dialog(),
            "reviews-close" => {
                self.reviews_dialog = false;
                self.pending_focus = Some("reviews-open".into());
            }
            "reviews-submit" => self.reviews_submit_gui(),
            "reviews-approve" => self.reviews_approve_gui(),
            "queue-open" => self.open_queue_dialog(),
            "queue-close" => {
                self.queue_dialog = false;
                self.pending_focus = Some("queue-open".into());
            }
            "queue-enqueue" => self.queue_enqueue_gui(),
            "storage-open" => self.open_storage_dialog(),
            "storage-close" => {
                self.storage_dialog = false;
                self.storage_plan_armed = false;
                self.pending_focus = Some("storage-open".into());
            }
            "storage-record" => self.storage_record_gui(),
            "storage-plan" => self.storage_plan_gui(),
            "gift-open" => self.open_gift_dialog(),
            "gift-close" => {
                self.gift_dialog = false;
                self.gift_plan_armed = false;
                self.pending_focus = Some("gift-open".into());
            }
            "gift-validate" => self.gift_validate_gui(),
            "gift-plan" => self.gift_plan_gui(),
            "sharing-open" => self.open_sharing_dialog(),
            "sharing-close" => {
                self.sharing_dialog = false;
                self.sharing_plan_armed = false;
                self.pending_focus = Some("sharing-open".into());
            }
            "sharing-record" => self.sharing_record_gui(),
            "sharing-plan" => self.sharing_plan_gui(),
            "bundles-open" => self.open_bundles_dialog(),
            "bundles-close" => {
                self.bundles_dialog = false;
                self.bundles_plan_armed = false;
                self.pending_focus = Some("bundles-open".into());
            }
            "bundles-quote" => self.bundles_quote_gui(),
            "bundles-plan" => self.bundles_plan_gui(),
            "price-open" => self.open_price_dialog(),
            "price-close" => {
                self.price_dialog = false;
                self.price_plan_armed = false;
                self.pending_focus = Some("price-open".into());
            }
            "price-record" => self.price_record_gui(),
            "price-plan" => self.price_plan_gui(),
            "media-open" => self.open_media_dialog(),
            "media-close" => {
                self.media_dialog = false;
                self.media_plan_armed = false;
                self.pending_focus = Some("media-open".into());
            }
            "media-record" => self.media_record_gui(),
            "media-plan" => self.media_plan_gui(),
            "compat-open" => self.open_compat_dialog(),
            "compat-close" => {
                self.compat_dialog = false;
                self.compat_plan_armed = false;
                self.pending_focus = Some("compat-open".into());
            }
            "compat-record" => self.compat_record_gui(),
            "compat-plan" => self.compat_plan_gui(),
            "editorial-open" => self.open_editorial_dialog(),
            "editorial-close" => {
                self.editorial_dialog = false;
                self.editorial_plan_armed = false;
                self.pending_focus = Some("editorial-open".into());
            }
            "editorial-record" => self.editorial_record_gui(),
            "editorial-plan" => self.editorial_plan_gui(),
            "parental-open" => self.open_parental_dialog(),
            "parental-close" => {
                self.parental_dialog = false;
                self.parental_plan_armed = false;
                self.pending_focus = Some("parental-open".into());
            }
            "parental-record" => self.parental_record_gui(),
            "parental-plan" => self.parental_plan_gui(),
            "preorder-open" => self.open_preorder_dialog(),
            "preorder-close" => {
                self.preorder_dialog = false;
                self.preorder_plan_armed = false;
                self.pending_focus = Some("preorder-open".into());
            }
            "preorder-record" => self.preorder_record_gui(),
            "preorder-plan" => self.preorder_plan_gui(),
            "addons-open" => self.open_addons_dialog(),
            "addons-close" => {
                self.addons_dialog = false;
                self.addons_plan_armed = false;
                self.pending_focus = Some("addons-open".into());
            }
            "addons-record" => self.addons_record_gui(),
            "addons-plan" => self.addons_plan_gui(),
            "notes-diff-open" => self.open_notes_diff_dialog(),
            "notes-diff-close" => {
                self.notes_diff_dialog = false;
                self.notes_diff_plan_armed = false;
                self.pending_focus = Some("notes-diff-open".into());
            }
            "notes-diff-record" => self.notes_diff_record_gui(),
            "notes-diff-plan" => self.notes_diff_plan_gui(),
            "grants-open" => self.open_grants_dialog(),
            "grants-close" => {
                self.grants_dialog = false;
                self.grants_plan_armed = false;
                self.pending_focus = Some("grants-open".into());
            }
            "grants-record" => self.grants_record_gui(),
            "grants-plan" => self.grants_plan_gui(),
            "responses-open" => self.open_responses_dialog(),
            "responses-close" => {
                self.responses_dialog = false;
                self.responses_plan_armed = false;
                self.pending_focus = Some("responses-open".into());
            }
            "responses-record" => self.responses_record_gui(),
            "responses-plan" => self.responses_plan_gui(),
            "facets-open" => self.open_facets_dialog(),
            "facets-close" => {
                self.facets_dialog = false;
                self.facets_plan_armed = false;
                self.pending_focus = Some("facets-open".into());
            }
            "facets-record" => self.facets_record_gui(),
            "facets-plan" => self.facets_plan_gui(),
            "bundle-depth-open" => self.open_bundle_depth_dialog(),
            "bundle-depth-close" => {
                self.bundle_depth_dialog = false;
                self.bundle_depth_plan_armed = false;
                self.pending_focus = Some("bundle-depth-open".into());
            }
            "bundle-depth-record" => self.bundle_depth_record_gui(),
            "bundle-depth-plan" => self.bundle_depth_plan_gui(),
            "region-open" => self.open_region_pricing_dialog(),
            "region-close" => {
                self.region_pricing_dialog = false;
                self.region_pricing_plan_armed = false;
                self.pending_focus = Some("region-open".into());
            }
            "region-record" => self.region_pricing_record_gui(),
            "region-plan" => self.region_pricing_plan_gui(),
            "subs-open" => self.open_subscriptions_dialog(),
            "subs-close" => {
                self.subscriptions_dialog = false;
                self.subscriptions_plan_armed = false;
                self.pending_focus = Some("subs-open".into());
            }
            "subs-record" => self.subscriptions_record_gui(),
            "subs-plan" => self.subscriptions_plan_gui(),
            "family-approvals-open" => self.open_family_approvals_dialog(),
            "family-approvals-close" => {
                self.family_approvals_dialog = false;
                self.family_approvals_plan_armed = false;
                self.pending_focus = Some("family-approvals-open".into());
            }
            "family-approvals-record" => self.family_approvals_record_gui(),
            "family-approvals-plan" => self.family_approvals_plan_gui(),
            "upd-sched-open" => self.open_update_scheduling_dialog(),
            "upd-sched-close" => {
                self.update_scheduling_dialog = false;
                self.update_scheduling_plan_armed = false;
                self.pending_focus = Some("upd-sched-open".into());
            }
            "upd-sched-record" => self.update_scheduling_record_gui(),
            "upd-sched-plan" => self.update_scheduling_plan_gui(),
            "dl-hist-open" => self.open_download_history_dialog(),
            "dl-hist-close" => {
                self.download_history_dialog = false;
                self.download_history_plan_armed = false;
                self.pending_focus = Some("dl-hist-open".into());
            }
            "dl-hist-record" => self.download_history_record_gui(),
            "dl-hist-plan" => self.download_history_plan_gui(),
            "ratings-hist-open" => self.open_ratings_histogram_dialog(),
            "ratings-hist-close" => {
                self.ratings_histogram_dialog = false;
                self.ratings_histogram_plan_armed = false;
                self.pending_focus = Some("ratings-hist-open".into());
            }
            "ratings-hist-record" => self.ratings_histogram_record_gui(),
            "ratings-hist-plan" => self.ratings_histogram_plan_gui(),
            "dev-verif-open" => self.open_developer_verification_dialog(),
            "dev-verif-close" => {
                self.developer_verification_dialog = false;
                self.developer_verification_plan_armed = false;
                self.pending_focus = Some("dev-verif-open".into());
            }
            "dev-verif-record" => self.developer_verification_record_gui(),
            "dev-verif-plan" => self.developer_verification_plan_gui(),
            "queue-pause-resume" => self.queue_pause_resume_gui(),
            "library-open" => self.open_library_dialog(),
            "library-close" => {
                self.library_dialog = false;
                self.reclaim_armed = false;
                self.pending_focus = Some("library-open".into());
            }
            "library-reclaim" => self.reclaim_library_gui(),
            "verify-library" => self.verify_library(),
            "reclaim-library" => self.reclaim_library_gui(),
            "portability-export" => self.export_state_gui(),
            "portability-import" => self.preview_import_gui(),
            "portability-apply" => self.apply_import_gui(),
            "rollback-confirm" => self.toggle_rollback_consent(false),
            "rollback-data" => self.toggle_rollback_consent(true),
            "rollback-execute" => {
                self.execute_rollback();
                if !self.channel_dialog {
                    self.pending_focus = Some("channel-open".into());
                }
            }
            _ => {
                if let Some(app_id) = id.strip_prefix("app-action:") {
                    let app_id = app_id.to_string();
                    self.primary_action(&app_id);
                    if self.view == View::Detail {
                        self.pending_focus = Some("detail-back".into());
                    }
                } else if let Some(app_id) = id.strip_prefix("app:") {
                    self.selected = app_id.to_string();
                    self.view = View::Detail;
                    self.pending_focus = Some("detail-back".into());
                } else if let Some(name) = id.strip_prefix("category:") {
                    self.category = match name {
                        "files" => Some(Category::Files),
                        "system" => Some(Category::System),
                        "developer" => Some(Category::Developer),
                        "productivity" => Some(Category::Productivity),
                        "suite" => Some(Category::Suite),
                        _ => None,
                    };
                    self.view = View::Home;
                    self.scroll_rows = 0;
                } else if let Some(name) = id.strip_prefix("channel:") {
                    let channel = match name {
                        "stable" => Some(Channel::Stable),
                        "beta" => Some(Channel::Beta),
                        "nightly" => Some(Channel::Nightly),
                        _ => None,
                    };
                    if let Some(channel) = channel {
                        self.set_channel(channel);
                    }
                }
            }
        }
    }

    /// Arrow/Home/End landing on a roving-group member selects
    /// it: nav and channel switch immediately, an app card only
    /// becomes the selection (Enter opens its detail).
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            if id.starts_with("nav:")
                || id.starts_with("channel:")
                || id.starts_with("category:")
                || id.starts_with("batch-mode:")
            {
                self.activate(&id);
            } else if let Some(app_id) = id.strip_prefix("app:") {
                self.selected = app_id.to_string();
            }
        }
    }

    /// Keyboard routing. Returns true when consumed. Legacy
    /// behaviour is preserved: Escape closes the dialog, leaves
    /// Detail, or clears the search (it never quit), Backspace
    /// edits the search, and typing arrives via `Event::Text`.
    fn handle_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        let search_focused = self.a11y.focused_id() == Some("search");
        let batch_field: Option<String> = if self.batch_dialog {
            self.a11y
                .focused_id()
                .filter(|id| {
                    matches!(
                        *id,
                        "batch-apps" | "batch-manifest" | "batch-pubkey" | "batch-artifacts"
                    )
                })
                .map(str::to_string)
        } else {
            None
        };
        match key {
            Key::Escape => {
                if self.artifact_dialog {
                    self.activate("artifact-close");
                } else if self.reviews_dialog {
                    self.activate("reviews-close");
                } else if self.queue_dialog {
                    self.activate("queue-close");
                } else if self.storage_dialog {
                    self.activate("storage-close");
                } else if self.gift_dialog {
                    self.activate("gift-close");
                } else if self.sharing_dialog {
                    self.activate("sharing-close");
                } else if self.bundles_dialog {
                    self.activate("bundles-close");
                } else if self.price_dialog {
                    self.activate("price-close");
                } else if self.media_dialog {
                    self.activate("media-close");
                } else if self.compat_dialog {
                    self.activate("compat-close");
                } else if self.editorial_dialog {
                    self.activate("editorial-close");
                } else if self.parental_dialog {
                    self.activate("parental-close");
                } else if self.preorder_dialog {
                    self.activate("preorder-close");
                } else if self.addons_dialog {
                    self.activate("addons-close");
                } else if self.notes_diff_dialog {
                    self.activate("notes-diff-close");
                } else if self.grants_dialog {
                    self.activate("grants-close");
                } else if self.responses_dialog {
                    self.activate("responses-close");
                } else if self.facets_dialog {
                    self.activate("facets-close");
                } else if self.bundle_depth_dialog {
                    self.activate("bundle-depth-close");
                } else if self.region_pricing_dialog {
                    self.activate("region-close");
                } else if self.update_scheduling_dialog {
                    self.activate("upd-sched-close");
                } else if self.download_history_dialog {
                    self.activate("dl-hist-close");
                } else if self.ratings_histogram_dialog {
                    self.activate("ratings-hist-close");
                } else if self.developer_verification_dialog {
                    self.activate("dev-verif-close");
                } else if self.family_approvals_dialog {
                    self.activate("family-approvals-close");
                } else if self.subscriptions_dialog {
                    self.activate("subs-close");
                } else if self.wishlist_dialog {
                    self.activate("wishlist-close");
                } else if self.batch_dialog {
                    self.activate("batch-close");
                } else if self.library_dialog {
                    self.activate("library-close");
                } else if self.updates_dialog {
                    self.activate("updates-close");
                } else if self.host_dialog {
                    self.activate("host-close");
                } else if self.channel_dialog {
                    self.activate("channel-close");
                } else if self.view == View::Detail {
                    self.activate("detail-back");
                } else {
                    self.set_query(String::new());
                }
                true
            }
            Key::Backspace => {
                if self.artifact_dialog && self.a11y.focused_id() == Some("artifact-path") {
                    self.artifact_path.pop();
                    self.artifact_pending = None;
                    return true;
                }
                if let Some(id) = batch_field.as_deref() {
                    let mut value = self.batch_field_value(id).to_string();
                    value.pop();
                    self.set_batch_field(id, value);
                } else if !self.batch_dialog {
                    let mut query = self.query.clone();
                    query.pop();
                    self.set_query(query);
                }
                true
            }
            Key::Tab => {
                let _ = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                true
            }
            Key::Char(c) if modifiers.alt && !modifiers.ctrl && !modifiers.meta => {
                match self
                    .a11y
                    .handle_key(A11yKey::AccessKey(c.to_ascii_lowercase()))
                {
                    A11yKeyOutcome::Focused(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            Key::Char(c)
                if (modifiers.ctrl || modifiers.meta)
                    && c.eq_ignore_ascii_case(&'f')
                    && !self.channel_dialog
                    && !self.host_dialog
                    && !self.updates_dialog
                    && !self.library_dialog
                    && !self.batch_dialog
                    && !self.wishlist_dialog
                    && !self.artifact_dialog =>
            {
                if self.a11y.focus("search") {
                    self.view = View::Home;
                    true
                } else {
                    false
                }
            }
            // Caret keys stay with the search field (no caret
            // model: typing appends, Backspace pops); Up/Down
            // still leave it for the lists.
            Key::Left | Key::Right | Key::Home | Key::End
                if search_focused || batch_field.is_some() =>
            {
                false
            }
            Key::PageUp | Key::PageDown
                if !self.channel_dialog
                    && !self.host_dialog
                    && !self.updates_dialog
                    && !self.library_dialog
                    && !self.batch_dialog
                    && !self.wishlist_dialog
                    && !self.artifact_dialog
                    && self.view != View::Detail =>
            {
                self.scroll_by(if key == Key::PageDown { 3 } else { -3 });
                true
            }
            Key::Down | Key::Up
                if self.artifact_dialog && self.a11y.focused_id() == Some("artifact-path") =>
            {
                let (candidates, _) = self.artifact_candidates();
                if !candidates.is_empty() {
                    let current = candidates
                        .iter()
                        .position(|c| c == self.artifact_path.trim());
                    let next = match (key, current) {
                        (Key::Down, Some(i)) => (i + 1) % candidates.len(),
                        (Key::Down, None) => 0,
                        (_, Some(0)) | (_, None) => candidates.len() - 1,
                        (_, Some(i)) => i - 1,
                    };
                    self.artifact_path = candidates[next].clone();
                    self.artifact_pending = None;
                }
                true
            }
            Key::Enter
                if self.artifact_dialog && self.a11y.focused_id() == Some("artifact-path") =>
            {
                // Safe default in the path field: verify
                // (installs nothing), never confirm.
                self.artifact_verify_action();
                true
            }
            Key::Left
            | Key::Right
            | Key::Up
            | Key::Down
            | Key::Home
            | Key::End
            | Key::PageUp
            | Key::PageDown => {
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    Key::End => A11yKey::End,
                    Key::PageUp => A11yKey::PageUp,
                    _ => A11yKey::PageDown,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            Key::Enter if batch_field.is_some() => {
                // Enter in a batch field is the safe dry run,
                // never the confirming press.
                self.plan_batch_gui();
                true
            }
            Key::Space if batch_field.is_some() => false,
            Key::Enter if search_focused => {
                // Enter in search moves to the first match.
                if let Some(entry) = self.visible().first() {
                    let id = entry.id.clone();
                    self.selected = id.clone();
                    self.a11y.focus(&format!("app:{id}"));
                }
                true
            }
            // Space in search is text (delivered via Event::Text).
            Key::Space if search_focused => false,
            Key::Enter | Key::Space => match self.a11y.handle_key(if key == Key::Enter {
                A11yKey::Enter
            } else {
                A11yKey::Space
            }) {
                A11yKeyOutcome::Activate(id) => {
                    self.activate(&id);
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// Drain AT commands (AT-SPI Action/Focus/Selection/
    /// EditableText) through the same activation path as
    /// keyboard/pointer. No caret, range value or multi-
    /// selection exists in Store, so those commands are
    /// honestly unhandled.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    if !self.hit_disabled(&action_id) {
                        self.a11y.pointer_focus(&action_id);
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.after_focus_move(A11yKeyOutcome::Focused(action_id));
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => {
                    if action_id == "artifact-path" && self.artifact_dialog {
                        self.artifact_path = text
                            .chars()
                            .filter(|c| !c.is_control() && !is_format_char(*c))
                            .take(1024)
                            .collect();
                        self.artifact_pending = None;
                    } else if self.batch_dialog
                        && matches!(
                            action_id.as_str(),
                            "batch-apps" | "batch-manifest" | "batch-pubkey" | "batch-artifacts"
                        )
                    {
                        self.set_batch_field(&action_id, text);
                        self.a11y.focus(&action_id);
                    } else if action_id == "search"
                        && !self.channel_dialog
                        && !self.host_dialog
                        && !self.artifact_dialog
                        && !self.batch_dialog
                    {
                        self.set_query(text);
                        self.view = View::Home;
                        self.a11y.focus("search");
                    }
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Store", Rect::new(0.0, 0.0, 1180.0, 760.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        if !self.hit_disabled(&id) {
                            self.a11y.pointer_focus(&id);
                            self.after_focus_move(A11yKeyOutcome::Focused(id));
                        }
                    }
                }
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Primary card/detail action for the app's current state.
    fn primary_action(&mut self, app_id: &str) {
        let Some(entry) = self.catalog.get(app_id).cloned() else {
            return;
        };
        let state = self.store.state(app_id);
        match &state {
            InstallState::NotInstalled
            | InstallState::UpdateAvailable { .. }
            | InstallState::Failed {
                retryable: true, ..
            } if entry.installable() => {
                if self.plan_demo {
                    self.status =
                        "Demo install-plan preview only: nothing was downloaded, installed, or persisted."
                            .into();
                    return;
                }
                let target = match &state {
                    InstallState::UpdateAvailable { available, .. } => available.clone(),
                    _ => entry.version.clone().unwrap(),
                };
                if let Some(installed) = state.installed_version() {
                    if target <= *installed {
                        self.status = format!(
                            "{} v{installed} is already installed; v{target} is not an update. Dismiss the failure or check for updates.",
                            entry.name
                        );
                        return;
                    }
                }
                // A configured/verified remote manifest means the
                // real path or an honest refusal, never a silent
                // simulated download dressed as an install.
                if self.remote_config.is_some() && self.remote_manifest.is_none() {
                    self.status =
                        "Check for updates first: a remote manifest is configured but none has been verified yet; nothing was downloaded."
                            .into();
                    return;
                }
                if let Some(manifest) = &self.remote_manifest {
                    match manifest.entry(app_id) {
                        None => {
                            self.status = format!(
                                "The verified manifest does not list {}; nothing was downloaded.",
                                entry.name
                            );
                            return;
                        }
                        Some(e) if e.version != target => {
                            self.status = format!(
                                "The verified manifest lists {} v{}, not v{target}; check for updates again. Nothing was downloaded.",
                                entry.name, e.version
                            );
                            return;
                        }
                        Some(e) if e.offered_revoked() => {
                            self.status = format!(
                                "{} v{} was revoked by the publisher; refusing to install it.",
                                entry.name, e.version
                            );
                            return;
                        }
                        Some(e) => {
                            // Pin/skip/hold/rollout gate updates
                            // here too, not only in offer display:
                            // a retry must not bypass policy.
                            if let Some(installed) =
                                self.store.state(app_id).installed_version().cloned()
                            {
                                if e.version > installed {
                                    let offer = UpdateOffer {
                                        app_id: app_id.to_string(),
                                        installed: installed.clone(),
                                        available: e.version.clone(),
                                        size_bytes: e.size_bytes,
                                        release_notes: e.release_notes.clone(),
                                        delta_size_bytes: None,
                                        security_floor: e.security_floor.clone(),
                                        installed_revocation: e
                                            .revocation(&installed)
                                            .map(|r| r.reason.clone()),
                                    };
                                    let mut policy =
                                        self.state.update_policy_for_manifest(manifest);
                                    policy.channel = self.channel.clone();
                                    let decision = evaluate_offer(
                                        &offer,
                                        &Channel::parse(&manifest.channel),
                                        &policy,
                                        now_unix(),
                                    );
                                    if !decision.is_offer() {
                                        self.status =
                                            format!("Update held by policy: {}", decision.label());
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
                // Real path: a signature-verified remote manifest
                // has this app. Download + SHA-256 verify + stage +
                // install on a worker thread; progress and result
                // come back over the channel polled in `tick`.
                if let Some(manifest_entry) = self
                    .remote_manifest
                    .as_ref()
                    .and_then(|m| m.entry(app_id))
                    .filter(|e| e.version == target)
                    .cloned()
                {
                    if self.start_verified_download(manifest_entry, DownloadKind::Install) {
                        self.status = format!(
                            "Downloading {} v{target} (HTTPS, signature + SHA-256 verified)",
                            entry.name
                        );
                    }
                    return;
                }
                let _ = self.store.apply(
                    app_id,
                    StoreEvent::RequestInstall {
                        target: target.clone(),
                        total_bytes: DEMO_TOTAL,
                    },
                );
                let _ = self.store.apply(app_id, StoreEvent::DownloadStarted);
                self.download_secs.insert(app_id.to_string(), 0.0);
                self.status = format!(
                    "Simulated download of {} v{target} (preview: no network fetch)",
                    entry.name
                );
            }
            InstallState::Downloading { .. } | InstallState::Queued { .. } => {
                self.cancel_download.store(true, Ordering::SeqCst);
                // Keep the app in real_downloading until the
                // worker reports: if the install already landed,
                // poll_remote records it truthfully instead of
                // pretending the cancel undid it.
                let _ = self.store.apply(app_id, StoreEvent::Cancelled);
                self.status = format!("Cancelling {}...", entry.name);
            }
            InstallState::Failed { .. } => {
                let _ = self.store.apply(app_id, StoreEvent::DismissFailure);
            }
            _ => {
                self.selected = app_id.to_string();
                self.view = View::Detail;
            }
        }
    }

    /// Shared verified install path for installs, updates and
    /// rollbacks: download the exact signed-manifest entry,
    /// SHA-256-verify, stage, install (never executes anything).
    /// Rollbacks always fetch the full artifact (no delta) and
    /// enter the state machine through `RequestRollback`, the
    /// only downgrade transition. Returns false (with an honest
    /// status) when the state machine refuses to start.
    fn start_verified_download(
        &mut self,
        manifest_entry: ManifestEntry,
        kind: DownloadKind,
    ) -> bool {
        if self.checking || !self.real_downloading.is_empty() {
            self.status =
                "Another store operation is already in progress; wait for it to finish.".into();
            return false;
        }
        let app_id = manifest_entry.app_id.clone();
        let target = manifest_entry.version.clone();
        if self.state_blocked {
            self.status =
                "Store state file is malformed; refusing to install until it is fixed.".into();
            return false;
        }
        // Transaction journal first (Leap-17): pin the signed
        // entry's hash/size before any byte moves, so a crash
        // mid-download/install is recoverable on next launch.
        // A pending journal (unresolved earlier crash) refuses
        // the new install instead of overwriting the evidence.
        let journal_from = self.state.installed.get(&app_id).cloned();
        let journaled = journal_from.as_ref() != Some(&target);
        if journaled {
            let txn = InstallTxn {
                app_id: app_id.clone(),
                from_version: journal_from,
                to_version: target.clone(),
                sha256_hex: manifest_entry.sha256_hex.to_ascii_lowercase(),
                size_bytes: manifest_entry.size_bytes,
                started_unix: now_unix(),
            };
            if let Err(e) = begin_install(&self.home, &txn) {
                self.status = format!("Refusing to start install for {app_id} v{target}: {e}");
                return false;
            }
        }
        let installed_version = self.store.state(&app_id).installed_version().cloned();
        let request = match &kind {
            DownloadKind::Install => StoreEvent::RequestInstall {
                target: target.clone(),
                total_bytes: manifest_entry.size_bytes,
            },
            DownloadKind::Rollback { .. } => StoreEvent::RequestRollback {
                target: target.clone(),
                total_bytes: manifest_entry.size_bytes,
            },
        };
        if let Err(e) = self.store.apply(&app_id, request) {
            if journaled {
                let _ = abort_install(&self.home, &app_id, &target);
            }
            self.status = format!("Refusing to start download for {app_id} v{target}: {e}");
            return false;
        }
        let _ = self.store.apply(&app_id, StoreEvent::DownloadStarted);
        self.download_secs.insert(app_id.clone(), 0.0);
        self.real_downloading.insert(app_id.clone());
        self.cancel_download.store(false, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.remote_rx = Some(rx);
        let cancel = self.cancel_download.clone();
        let home = self.home.clone();
        let allow_delta = matches!(kind, DownloadKind::Install);
        std::thread::spawn(move || {
            let client = crabby_core::net::HttpClient::default();
            let tx_progress = tx.clone();
            let progress_id = app_id.clone();
            // Delta path (installs/updates only) when the installed
            // artifact is on disk and the signed manifest carries a
            // delta from exactly its version+hash; otherwise the
            // full verified download.
            let base_bytes = if allow_delta {
                installed_version.as_ref().and_then(|v| {
                    std::fs::read(
                        home.join("install")
                            .join(&app_id)
                            .join(&v.raw)
                            .join("artifact.bin"),
                    )
                    .ok()
                })
            } else {
                None
            };
            let base_sha = base_bytes
                .as_ref()
                .map(|b| hex_encode(&foundation::crypto::sha256(b)));
            let plan = plan_download(
                &manifest_entry,
                installed_version.as_ref(),
                base_sha.as_deref(),
            );
            let mut progress = |p: DownloadProgress| {
                let _ = tx_progress.send(RemoteMsg::Progress(
                    progress_id.clone(),
                    p.downloaded,
                    p.total,
                ));
                !cancel.load(Ordering::SeqCst)
            };
            let result = match (&plan, &base_bytes) {
                (DownloadPlan::Delta(d), Some(base)) => download_delta_and_stage(
                    &client,
                    &manifest_entry,
                    d,
                    base,
                    &home.join("stage"),
                    None,
                    &mut progress,
                )
                .or_else(|e| {
                    if matches!(
                        e,
                        RemoteError::InsufficientSpace { .. } | RemoteError::Cancelled
                    ) {
                        // A full download needs the same peak
                        // space and the user already said stop:
                        // retrying would only repeat the refusal.
                        return Err(e);
                    }
                    // Delta failed verification: one full-download
                    // fallback, still fully verified, never partial.
                    download_and_stage(
                        &client,
                        &manifest_entry,
                        &home.join("stage"),
                        None,
                        &mut progress,
                    )
                }),
                _ => download_and_stage(
                    &client,
                    &manifest_entry,
                    &home.join("stage"),
                    None,
                    &mut progress,
                ),
            }
            .and_then(|_staged| {
                install_staged(&home.join("stage"), &home.join("install"), &manifest_entry)
                    .map(|i| i.installed_path.display().to_string())
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(RemoteMsg::Downloaded(app_id, kind, result));
        });
        true
    }

    /// Rollback candidate for the channel dialog, from real
    /// persisted history only (preview seed state has no history
    /// and never offers a rollback). Offered only when the
    /// planner refuses solely for missing confirmation, i.e. the
    /// signature-verified manifest lists the exact known-good
    /// target on an accepted channel and it is strictly older.
    fn rollback_offer(&self) -> Option<RollbackOffer> {
        let candidates: Vec<(String, Version, Version)> = self
            .state
            .installed
            .iter()
            .filter_map(|(id, from)| {
                self.state
                    .rollback_target(id)
                    .map(|to| (id.clone(), from.clone(), to))
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        if self.state_blocked {
            return Some(RollbackOffer::Refused(
                "Rollback: store state file is malformed; refusing to change installs until it is fixed."
                    .into(),
            ));
        }
        if !self.persisted && !self.rollback_demo {
            return Some(RollbackOffer::Refused(
                "Rollback: preview state only; no real install history to roll back.".into(),
            ));
        }
        let Some(manifest) = &self.remote_manifest else {
            let (_, _, to) = &candidates[0];
            return Some(RollbackOffer::Refused(format!(
                "Rollback: v{to} is known-good, but no signature-verified manifest lists it yet; refusing unsigned rollback."
            )));
        };
        let mut first_refusal: Option<String> = None;
        for (app_id, from, to) in candidates {
            if self.checking
                || self.real_downloading.contains(&app_id)
                || self.store.state(&app_id).is_busy()
            {
                first_refusal.get_or_insert_with(|| {
                    "Rollback: another store operation is in progress; wait for it to finish."
                        .into()
                });
                continue;
            }
            // `remote_manifest` is only set after signature +
            // channel + freshness/anti-rollback gates pass (or the
            // labeled test-signed demo), hence verified=true. The
            // two acknowledgements are deliberately false here:
            // NotConfirmed is the only refusal that means
            // "eligible modulo consent".
            match plan_rollback(
                &app_id,
                &from,
                &to,
                manifest,
                true,
                &self.channel,
                false,
                false,
            ) {
                Err(RollbackRefusal::NotConfirmed) => {
                    let entry = manifest
                        .entry(&app_id)
                        .filter(|e| e.version == to)
                        .cloned()
                        .expect("planner verified the exact target entry");
                    // Planner warnings for display only; planning
                    // is pure and grants nothing — execution
                    // re-plans with the user's real consent.
                    let warnings = plan_rollback(
                        &app_id,
                        &from,
                        &to,
                        manifest,
                        true,
                        &self.channel,
                        true,
                        true,
                    )
                    .map(|plan| plan.warnings)
                    .unwrap_or_default();
                    return Some(RollbackOffer::Eligible {
                        app_id,
                        from,
                        to,
                        entry,
                        warnings,
                    });
                }
                Err(refusal) => {
                    first_refusal.get_or_insert_with(|| format!("Rollback: {}", refusal.label()));
                }
                Ok(_) => {
                    first_refusal.get_or_insert_with(|| {
                        "Rollback: planner unexpectedly approved without consent; refusing.".into()
                    });
                }
            }
        }
        first_refusal.map(RollbackOffer::Refused)
    }

    fn rollback_consent_flags(&self, app_id: &str, from: &Version, to: &Version) -> (bool, bool) {
        match &self.rollback_consent {
            Some(c) if c.app_id == app_id && &c.from == from && &c.to == to => {
                (c.confirmed, c.data_ack)
            }
            _ => (false, false),
        }
    }

    /// Toggle one consent checkbox for the currently offered
    /// candidate. Consent for any other candidate is discarded.
    fn toggle_rollback_consent(&mut self, data_ack: bool) {
        let Some(RollbackOffer::Eligible {
            app_id, from, to, ..
        }) = self.rollback_offer()
        else {
            return;
        };
        let (confirmed, ack) = self.rollback_consent_flags(&app_id, &from, &to);
        self.rollback_consent = Some(RollbackConsent {
            app_id,
            from,
            to,
            confirmed: if data_ack { confirmed } else { !confirmed },
            data_ack: if data_ack { !ack } else { ack },
        });
    }

    /// Close the channel dialog. Cancelling is always safe: no
    /// download starts and collected consent is discarded.
    fn close_channel_dialog(&mut self) {
        if self.rollback_consent.is_some() {
            self.status = "Rollback cancelled; nothing was downloaded or changed.".into();
        }
        self.rollback_consent = None;
        self.channel_dialog = false;
    }

    /// Host-conditions lines for the dialog: the probe's own
    /// observed/unknown account plus the scheduling consequence
    /// under the default policy (Notify: automatic work never
    /// runs, whatever the host facts are).
    fn host_lines(&self) -> Vec<String> {
        let Some(probe) = &self.host_probe else {
            return vec![self.t("host_not_probed").to_string()];
        };
        let mut lines = probe.lines();
        lines.push(format!(
            "{}: {}",
            self.t("host_pending"),
            self.store.updates_pending()
        ));
        lines.push(self.t("host_policy_note").to_string());
        lines
    }

    fn updates_lines(&self) -> Vec<String> {
        let Some(manifest) = &self.remote_manifest else {
            return vec![self.t("updates_plan_none").to_string()];
        };
        let installed: Vec<(String, Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let offers = check_updates(&installed, manifest);
        let mut policy = self.state.update_policy_for_manifest(manifest);
        policy.channel = self.channel.clone();
        let evaluated = evaluate_offers(
            &offers,
            &Channel::parse(&manifest.channel),
            &policy,
            now_unix(),
        );
        let report = build_updates_report(&evaluated);
        let mut lines = vec![self.t("updates_plan_note").to_string()];
        lines.extend(report.report_lines(10));
        lines
    }
    fn open_updates_dialog(&mut self) {
        self.updates_dialog = true;
        self.status = self.t("updates_plan_status").to_string();
        self.pending_focus = Some("updates-close".into());
    }
    fn library_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("library_detail_note").to_string()];
        match &self.library_audit {
            Some(audit) => {
                lines.push(audit.summary());
                if self.remote_manifest.is_none() && !self.audit_demo {
                    lines.push(
                        "No signature-verified manifest loaded: current artifacts checked for self-consistency only."
                            .into(),
                    );
                }
                lines.extend(audit.findings.iter().take(12).map(|f| f.label()));
                if audit.findings.len() > 12 {
                    lines.push(format!(
                        "... and {} more finding(s) (full list: --audit-library)",
                        audit.findings.len() - 12
                    ));
                }
            }
            None => lines.push(self.t("library_detail_none").to_string()),
        }
        lines
    }
    fn open_library_dialog(&mut self) {
        if self.library_audit.is_none() {
            self.verify_library();
        }
        self.library_dialog = true;
        self.status = self.t("library_detail_status").to_string();
        self.pending_focus = Some("library-reclaim".into());
    }
    fn open_wishlist_dialog(&mut self) {
        self.wishlist_dialog = true;
        self.status = self.t("wishlist_status").to_string();
        self.pending_focus = Some("wishlist-collection".into());
    }

    fn wishlist_candidates(&self) -> Vec<(String, String)> {
        self.catalog
            .apps
            .iter()
            .map(|e| {
                let suffix = match self.wishlist.entries.get(&e.id) {
                    Some(c) => format!(" ({c})"),
                    None => String::new(),
                };
                (e.id.clone(), format!("{}{suffix}", e.name))
            })
            .collect()
    }

    fn wishlist_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("wishlist_note").to_string()];
        if let Some(blocked) = &self.wishlist_blocked {
            lines.push(format!(
                "Wishlist file refused ({blocked}); toggles will not overwrite it."
            ));
        }
        if self.wishlist.entries.is_empty() {
            lines.push(self.t("wishlist_empty").to_string());
        } else {
            for (collection, apps) in self.wishlist.collections() {
                lines.push(format!("{collection}: {}", apps.join(", ")));
            }
        }
        lines
    }

    fn wishlist_toggle_gui(&mut self, app_id: &str) {
        if self.wishlist_demo {
            self.status =
                "Demo wishlist preview (in-memory only): toggles are disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.wishlist_blocked {
            self.status = format!("Wishlist file refused ({blocked}); not overwriting it.");
            return;
        }
        let collection = self.wishlist_collection.clone();
        match self.wishlist.toggle(app_id, &collection) {
            Ok(wished) => match save_wishlist(&self.home.clone(), &self.wishlist) {
                Ok(_) => {
                    self.status = format!(
                        "{app_id} {} {collection} (local only; {})",
                        if wished { "wished in" } else { "removed from" },
                        self.wishlist.summary()
                    );
                }
                Err(e) => {
                    // Roll back the in-memory toggle: disk is truth.
                    let _ = self.wishlist.toggle(app_id, &collection);
                    self.status = format!("Could not save wishlist: {e}");
                }
            },
            Err(e) => self.status = e,
        }
    }

    fn seed_wishlist_demo(&mut self) {
        self.persisted = false;
        self.wishlist_demo = true;
        self.wishlist = Wishlist::default();
        let _ = self.wishlist.toggle("com.crabbyfiles.notes", "Later");
        let _ = self.wishlist.toggle("com.crabbyfiles.mail", "Work");
        let _ = self.wishlist.toggle("com.crabbyfiles.office", "Work");
        self.view = View::Detail;
        self.open_wishlist_dialog();
        self.status =
            "Demo wishlist preview (in-memory only): toggles are disabled and nothing persists"
                .into();
    }

    fn open_reviews_dialog(&mut self) {
        self.reviews_dialog = true;
        self.status = self.t("reviews_status").to_string();
        self.pending_focus = Some("reviews-submit".into());
    }

    fn reviews_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("reviews_note").to_string()];
        if let Some(blocked) = &self.reviews_blocked {
            lines.push(format!(
                "Reviews file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.reviews.lines(Some(&self.selected), 6));
        lines
    }

    fn reviews_submit_gui(&mut self) {
        if self.reviews_demo {
            self.status =
                "Demo reviews preview (in-memory only): submitting is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.reviews_blocked {
            self.status = format!("Reviews file refused ({blocked}); not overwriting it.");
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let app_id = self.selected.clone();
        match self.reviews.submit(
            &app_id,
            "You",
            5,
            "Works well",
            "Submitted from the local store; pending moderation, not published.",
            now,
        ) {
            Ok(review) => match save_reviews(&self.home.clone(), &self.reviews) {
                Ok(_) => {
                    self.status = format!(
                        "Review {} submitted pending (local only; not published)",
                        review.id
                    );
                }
                Err(e) => {
                    self.reviews.entries.retain(|r| r.id != review.id);
                    self.status = format!("Could not save reviews: {e}");
                }
            },
            Err(e) => self.status = e,
        }
    }

    fn reviews_approve_gui(&mut self) {
        if self.reviews_demo {
            self.status =
                "Demo reviews preview (in-memory only): moderation is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.reviews_blocked {
            self.status = format!("Reviews file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(id) = self
            .reviews
            .entries
            .iter()
            .find(|r| r.state == ReviewState::Pending)
            .map(|r| r.id.clone())
        else {
            self.status = "No pending review to approve.".into();
            return;
        };
        match self.reviews.moderate(&id, ReviewState::Approved) {
            Ok(review) => match save_reviews(&self.home.clone(), &self.reviews) {
                Ok(_) => {
                    self.status = format!("Review {} approved (local only)", review.id);
                }
                Err(e) => {
                    let _ = self.reviews.moderate(&id, ReviewState::Flagged);
                    self.status = format!("Could not save reviews: {e}");
                }
            },
            Err(e) => self.status = e,
        }
    }

    fn seed_reviews_demo(&mut self) {
        self.persisted = false;
        self.reviews_demo = true;
        self.reviews = Reviews::default();
        let app = self.selected.clone();
        let _ = self.reviews.submit(
            &app,
            "Ada",
            5,
            "Fast and calm",
            "Works offline, no telemetry.",
            1_700_000_000,
        );
        let _ = self.reviews.submit(
            &app,
            "Bo",
            4,
            "Solid",
            "Good defaults; wants more themes.",
            1_700_100_000,
        );
        if let Some(first) = self.reviews.entries.first().map(|r| r.id.clone()) {
            let _ = self.reviews.moderate(&first, ReviewState::Approved);
            let _ = self.reviews.mark_helpful(&first);
        }
        self.view = View::Detail;
        self.open_reviews_dialog();
        self.status =
            "Demo reviews preview (in-memory only): moderation is disabled and nothing persists"
                .into();
    }

    fn open_queue_dialog(&mut self) {
        self.queue_dialog = true;
        self.status = self.t("queue_status").to_string();
        self.pending_focus = Some("queue-enqueue".into());
    }

    fn queue_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("queue_note").to_string()];
        if let Some(blocked) = &self.queue_blocked {
            lines.push(format!(
                "Download-queue file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.queue.lines(8));
        lines
    }

    fn queue_apply_gui(&mut self, action: &str) {
        if self.queue_demo {
            self.status =
                "Demo download-queue preview (in-memory only): changes are disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.queue_blocked {
            self.status = format!("Download-queue file refused ({blocked}); not overwriting it.");
            return;
        }
        let before = self.queue.clone();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match self.queue.apply(action, now) {
            Ok(entry) => match save_queue(&self.home.clone(), &self.queue) {
                Ok(_) => self.status = format!("Queue: {}", entry.label()),
                Err(e) => {
                    self.queue = before;
                    self.status = format!("Could not save download queue: {e}");
                }
            },
            Err(e) => self.status = e,
        }
    }

    fn queue_enqueue_gui(&mut self) {
        let version = self
            .catalog
            .get(&self.selected)
            .map(|e| e.version_label())
            .unwrap_or_else(|| "0.2.0".into());
        let version = version.trim_start_matches('v').to_string();
        let action = format!("enqueue:{}:{}:4200000", self.selected, version);
        self.queue_apply_gui(&action);
    }

    fn queue_pause_resume_gui(&mut self) {
        let Some(entry) = self
            .queue
            .entries
            .iter()
            .find(|e| !e.state.is_terminal())
            .cloned()
        else {
            self.status = "Download queue has no active entry to pause or resume.".into();
            return;
        };
        let action = match entry.state {
            QueueState::Active => format!("pause:{}", entry.app_id),
            QueueState::Paused | QueueState::Failed => format!("resume:{}", entry.app_id),
            QueueState::Queued => format!("start:{}", entry.app_id),
            other => {
                self.status = format!(
                    "{} is {}; nothing to pause or resume.",
                    entry.app_id,
                    other.token()
                );
                return;
            }
        };
        self.queue_apply_gui(&action);
    }

    fn seed_queue_demo(&mut self) {
        self.persisted = false;
        self.queue_demo = true;
        self.queue = DownloadQueue::default();
        let _ = self.queue.enqueue(
            "com.crabbyfiles.notes",
            "0.2.0",
            4_200_000,
            10,
            3,
            1_700_000_000,
        );
        let _ = self.queue.enqueue(
            "com.crabbyfiles.mail",
            "0.2.0",
            6_800_000,
            0,
            3,
            1_700_000_100,
        );
        let _ = self.queue.enqueue(
            "com.crabbyfiles.office",
            "0.2.0",
            12_400_000,
            0,
            3,
            1_700_000_200,
        );
        let _ = self.queue.start("com.crabbyfiles.notes", 2);
        let _ = self.queue.progress("com.crabbyfiles.notes", 2_600_000);
        let _ = self.queue.start("com.crabbyfiles.mail", 2);
        let _ = self.queue.progress("com.crabbyfiles.mail", 900_000);
        let _ = self.queue.pause("com.crabbyfiles.mail");
        self.view = View::Detail;
        self.open_queue_dialog();
        self.status =
            "Demo download-queue preview (in-memory only): changes are disabled and nothing persists"
                .into();
    }

    fn open_storage_dialog(&mut self) {
        self.storage_dialog = true;
        self.storage_plan_armed = false;
        self.status = self.t("storage_status").to_string();
        self.pending_focus = Some("storage-record".into());
    }

    fn storage_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("storage_note").to_string()];
        if let Some(blocked) = &self.usage_blocked {
            lines.push(format!(
                "Storage-usage file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.usage.lines(None, 6));
        if self.storage_plan_armed {
            match self.usage.clear_cache_plan(Some(&self.selected), true) {
                Ok(plan) => lines.extend(plan.lines()),
                Err(e) => lines.push(e),
            }
        }
        lines
    }

    fn storage_record_gui(&mut self) {
        if self.storage_demo {
            self.status =
                "Demo storage preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.usage_blocked {
            self.status = format!("Storage-usage file refused ({blocked}); not overwriting it.");
            return;
        }
        // Live measurement of the canonical per-app roots
        // under the store home; missing roots are reported
        // absent, never invented from the catalog.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let app_id = self.selected.clone();
        let before = self.usage.clone();
        match measure_and_record(&mut self.usage, &self.home.clone(), &app_id, now) {
            Ok((recorded, _)) => match save_usage(&self.home.clone(), &self.usage) {
                Ok(_) => {
                    self.storage_plan_armed = false;
                    self.status = format!("Measured live: {}", recorded.label());
                }
                Err(e) => {
                    self.usage = before;
                    self.status = format!("Could not save storage usage: {e}");
                }
            },
            Err(e) => self.status = e,
        }
    }

    fn storage_plan_gui(&mut self) {
        if self.storage_demo {
            self.status =
                "Demo storage preview (in-memory only): planning is disabled and nothing persists"
                    .into();
            return;
        }
        // Two-step: first click arms and shows the exact
        // cache/log targets for the selected app; second
        // click executes the safe executor (cache/logs
        // contents only, preflighted, symlinks refuse).
        if !self.storage_plan_armed {
            match self.usage.clear_cache_plan(Some(&self.selected), false) {
                Ok(plan) => {
                    self.storage_plan_armed = true;
                    self.status = format!(
                        "{}; review the exact targets, then confirm to clear cache/logs only",
                        plan.summary()
                    );
                }
                Err(e) => self.status = e,
            }
            return;
        }
        self.storage_plan_armed = false;
        match execute_clear_cache(&self.home.clone(), Some(&self.selected), true) {
            Ok(report) => {
                // Refresh the snapshot so sizes stay truthful.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let app_id = self.selected.clone();
                if measure_and_record(&mut self.usage, &self.home.clone(), &app_id, now).is_ok() {
                    let _ = save_usage(&self.home.clone(), &self.usage);
                }
                self.status = report.summary();
            }
            Err(e) => self.status = e,
        }
    }

    fn seed_storage_demo(&mut self) {
        self.persisted = false;
        self.storage_demo = true;
        self.usage = StorageUsage::default();
        let _ = self.usage.record(
            "com.crabbyfiles.notes",
            parse_sizes("app=10485760,cache=2097152,logs=65536,data=524288,documents=131072")
                .unwrap_or_default(),
            1_700_000_000,
        );
        let _ = self.usage.record(
            "com.crabbyfiles.mail",
            parse_sizes("app=15728640,cache=5242880,logs=131072,data=2097152,downloads=1048576")
                .unwrap_or_default(),
            1_700_000_100,
        );
        self.view = View::Detail;
        self.open_storage_dialog();
        self.storage_plan_armed = true;
        self.status =
            "Demo storage preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_gift_dialog(&mut self) {
        self.gift_dialog = true;
        self.gift_plan_armed = false;
        self.status = self.t("gift_status").to_string();
        self.pending_focus = Some("gift-validate".into());
    }

    fn gift_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("gift_note").to_string()];
        if let Some(blocked) = &self.gift_blocked {
            lines.push(format!(
                "Gift-plans file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.gift_plans.lines(6));
        lines
    }

    fn gift_validate_gui(&mut self) {
        // Validates a labelled demo code so the format
        // check is visible without typing a real code
        // into a screenshot; real codes go through the
        // CLI/agent and are never stored or logged.
        match code_from_payload("DEM01234567").and_then(|code| validate_code(&code)) {
            Ok(masked) => {
                self.status = format!(
                    "Demo code {masked} is well-formed (format + checksum only; nothing redeemed)"
                );
            }
            Err(e) => self.status = e,
        }
    }

    fn gift_plan_gui(&mut self) {
        if self.gift_demo {
            self.status =
                "Demo gift preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.gift_blocked {
            self.status = format!("Gift-plans file refused ({blocked}); not overwriting it.");
            return;
        }
        // Two-step arm/confirm, but the GUI never accepts
        // a typed code: recording a real plan is CLI/agent
        // only so codes stay out of screenshots and logs.
        if !self.gift_plan_armed {
            self.gift_plan_armed = true;
            self.status =
                "Review: recording keeps only the masked code. Confirm to see how to record."
                    .into();
            return;
        }
        self.gift_plan_armed = false;
        self.status =
            "Record a real plan with: crabby-store --gift-plan <code> --denomination <label> (masked only; nothing redeemed)"
                .into();
    }

    fn seed_gift_demo(&mut self) {
        self.persisted = false;
        self.gift_demo = true;
        self.gift_plans = GiftPlans::default();
        if let Ok(code) = code_from_payload("AB12CD34EF5") {
            let _ = self
                .gift_plans
                .plan(&code, "25 USD gift card", 1_700_000_000);
        }
        if let Ok(code) = code_from_payload("ZZ99YY88XX7") {
            if let Ok(plan) = self
                .gift_plans
                .plan(&code, "10 USD gift card", 1_700_100_000)
            {
                let _ = self
                    .gift_plans
                    .move_state(&plan.id, RedeemState::RedeemedElsewhere);
            }
        }
        self.view = View::Detail;
        self.open_gift_dialog();
        self.status =
            "Demo gift preview (in-memory only): recording is disabled and nothing persists".into();
    }

    fn open_sharing_dialog(&mut self) {
        self.sharing_dialog = true;
        self.sharing_plan_armed = false;
        self.status = self.t("sharing_status").to_string();
        self.pending_focus = Some("sharing-record".into());
    }

    fn sharing_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("sharing_note").to_string()];
        if let Some(blocked) = &self.sharing_blocked {
            lines.push(format!(
                "Sharing file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.sharing.lines(8));
        if self.sharing_plan_armed {
            if let Ok(plan) = self.sharing.share_plan(&self.selected, "Family member") {
                lines.extend(plan);
            }
        }
        lines
    }

    fn sharing_record_gui(&mut self) {
        if self.sharing_demo {
            self.status =
                "Demo sharing preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.sharing_blocked {
            self.status = format!("Sharing file refused ({blocked}); not overwriting it.");
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match self
            .sharing
            .record(
                &self.selected.clone(),
                "You",
                ShareState::Owned,
                Vec::new(),
                now,
            )
            .and_then(|line| save_sharing(&self.home, &self.sharing).map(|_| line))
        {
            Ok(line) => self.status = format!("Recorded {line} (local record only)"),
            Err(e) => self.status = format!("Sharing refused: {e}"),
        }
    }

    fn sharing_plan_gui(&mut self) {
        if self.sharing_demo {
            self.status =
                "Demo sharing preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.sharing_blocked {
            self.status = format!("Sharing file refused ({blocked}); not overwriting it.");
            return;
        }
        if !self.sharing_plan_armed {
            match self.sharing.share_plan(&self.selected, "Family member") {
                Ok(_) => {
                    self.sharing_plan_armed = true;
                    self.status =
                        "Review the share plan, then confirm to record it locally. Nobody is invited or granted access."
                            .into();
                }
                Err(e) => self.status = format!("Sharing refused: {e}"),
            }
            return;
        }
        self.sharing_plan_armed = false;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = self.sharing.get(&self.selected).cloned();
        let result = entry
            .ok_or_else(|| "no sharing record for selected app".to_string())
            .and_then(|entry| {
                let mut members = entry.members.clone();
                members.push("Family member".into());
                self.sharing.record(
                    &self.selected.clone(),
                    &entry.owner_label,
                    ShareState::SharedOut,
                    members,
                    now,
                )
            })
            .and_then(|line| save_sharing(&self.home, &self.sharing).map(|_| line));
        match result {
            Ok(line) => {
                self.status =
                    format!("Recorded share plan {line} (local only; nobody granted access)")
            }
            Err(e) => self.status = format!("Sharing refused: {e}"),
        }
    }

    fn seed_sharing_demo(&mut self) {
        self.persisted = false;
        self.sharing_demo = true;
        self.sharing = Sharing::demo();
        self.view = View::Detail;
        self.open_sharing_dialog();
        self.sharing_plan_armed = false;
        self.status =
            "Demo sharing preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_bundles_dialog(&mut self) {
        self.bundles_dialog = true;
        self.bundles_plan_armed = false;
        self.status = self.t("bundles_status").to_string();
        self.pending_focus = Some("bundles-quote".into());
    }

    fn bundles_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("bundles_note").to_string()];
        if let Some(blocked) = &self.bundles_blocked {
            lines.push(format!(
                "Bundles file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.bundles.lines(8));
        if let Some(first) = self.bundles.bundles.first() {
            if let Ok(quote) = first.quote(&[self.selected.clone()]) {
                lines.extend(quote.lines());
            }
        }
        lines
    }

    fn bundles_quote_gui(&mut self) {
        match self.bundles.bundles.first() {
            Some(bundle) => match bundle.quote(&[self.selected.clone()]) {
                Ok(quote) => {
                    self.status = format!(
                        "Quote {}: complete for {} (quote only; nothing bought)",
                        bundle.id,
                        bundle_money(quote.complete_price_cents, &quote.currency)
                    )
                }
                Err(e) => self.status = format!("Bundles refused: {e}"),
            },
            None => {
                self.status =
                    "No bundles recorded yet: record one with crabby-store --bundle-record <spec>"
                        .into()
            }
        }
    }

    fn bundles_plan_gui(&mut self) {
        if self.bundles_demo {
            self.status =
                "Demo bundles preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.bundles_blocked {
            self.status = format!("Bundles file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(bundle_id) = self.bundles.bundles.first().map(|b| b.id.clone()) else {
            self.status =
                "No bundles recorded yet: record one with crabby-store --bundle-record <spec>"
                    .into();
            return;
        };
        if !self.bundles_plan_armed {
            self.bundles_plan_armed = true;
            self.status =
                "Review the complete-my-bundle quote, then confirm to record the plan locally. Nothing is bought."
                    .into();
            return;
        }
        self.bundles_plan_armed = false;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match self
            .bundles
            .record_plan(&bundle_id, &[self.selected.clone()], now)
            .and_then(|quote| save_bundles(&self.home, &self.bundles).map(|_| quote))
        {
            Ok(quote) => {
                self.status = format!(
                    "Recorded complete-my-bundle plan for {} ({}; nothing bought)",
                    bundle_id,
                    bundle_money(quote.complete_price_cents, &quote.currency)
                )
            }
            Err(e) => self.status = format!("Bundles refused: {e}"),
        }
    }

    fn seed_bundles_demo(&mut self) {
        self.persisted = false;
        self.bundles_demo = true;
        self.bundles = Bundles::demo();
        self.selected = "com.crabbyfiles.notes".into();
        self.view = View::Detail;
        self.open_bundles_dialog();
        self.status =
            "Demo bundles preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_price_dialog(&mut self) {
        self.price_dialog = true;
        self.price_plan_armed = false;
        self.status = self.t("price_status").to_string();
        self.pending_focus = Some("price-record".into());
    }

    fn price_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("price_note").to_string()];
        if let Some(blocked) = &self.price_blocked {
            lines.push(format!(
                "Price-history file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.price_history.lines(8));
        if let Ok(plan) = self.price_history.alert_plan(&self.selected, "USD", 0) {
            lines.extend(plan);
        }
        lines
    }

    fn price_record_gui(&mut self) {
        if self.price_demo {
            self.status =
                "Demo price preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.price_blocked {
            self.status = format!("Price-history file refused ({blocked}); not overwriting it.");
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Suite catalog apps are free; record exactly that,
        // labelled with its source. No invented prices.
        let result = self
            .price_history
            .record_observation(PriceObservation {
                app_id: self.selected.clone(),
                currency: "USD".into(),
                price_cents: 0,
                source: "catalog (free)".into(),
                observed_unix: now,
            })
            .and_then(|lines| save_price_history(&self.home, &self.price_history).map(|_| lines));
        match result {
            Ok(lines) => self.status = lines.join(" "),
            Err(e) => self.status = format!("Price history refused: {e}"),
        }
    }

    fn price_plan_gui(&mut self) {
        if self.price_demo {
            self.status =
                "Demo price preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.price_blocked {
            self.status = format!("Price-history file refused ({blocked}); not overwriting it.");
            return;
        }
        if !self.price_plan_armed {
            match self.price_history.alert_plan(&self.selected, "USD", 0) {
                Ok(_) => {
                    self.price_plan_armed = true;
                    self.status =
                        "Review the sale-alert plan, then confirm to record it locally. Nobody is notified and nothing is bought."
                            .into();
                }
                Err(e) => self.status = format!("Price history refused: {e}"),
            }
            return;
        }
        self.price_plan_armed = false;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let result = self
            .price_history
            .record_alert(SaleAlert {
                app_id: self.selected.clone(),
                currency: "USD".into(),
                target_cents: 0,
                state: AlertState::Armed,
                created_unix: now,
                expires_unix: None,
            })
            .and_then(|line| save_price_history(&self.home, &self.price_history).map(|_| line));
        match result {
            Ok(line) => {
                self.status =
                    format!("Recorded {line} (local only; nobody notified, nothing bought)")
            }
            Err(e) => self.status = format!("Price history refused: {e}"),
        }
    }

    fn seed_price_demo(&mut self) {
        self.persisted = false;
        self.price_demo = true;
        self.price_history = PriceHistory::demo();
        self.selected = "com.example.photo-editor".into();
        self.view = View::Detail;
        self.open_price_dialog();
        self.status =
            "Demo price preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_media_dialog(&mut self) {
        self.media_dialog = true;
        self.media_plan_armed = false;
        self.status = self.t("detail_status").to_string();
        self.pending_focus = Some("media-record".into());
    }

    fn media_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("detail_note").to_string()];
        if let Some(blocked) = &self.media_blocked {
            lines.push(format!(
                "App-detail file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.app_detail.lines(8));
        if let Ok(plan) = self.app_detail.declare_plan(&self.selected) {
            lines.extend(plan);
        }
        lines
    }

    fn media_record_gui(&mut self) {
        if self.media_demo {
            self.status =
                "Demo media preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.media_blocked {
            self.status = format!("App-detail file refused ({blocked}); not overwriting it.");
            return;
        }
        let result = self
            .app_detail
            .record_media(MediaItem {
                app_id: self.selected.clone(),
                kind: MediaKind::Icon,
                label: "app-icon.png".into(),
                alt_text: format!("{} app icon", self.selected),
                width: 512,
                height: 512,
            })
            .and_then(|line| save_app_detail(&self.home, &self.app_detail).map(|_| line));
        match result {
            Ok(line) => {
                self.status =
                    format!("Recorded {line} (declaration only; nothing verified or published)")
            }
            Err(e) => self.status = format!("App detail refused: {e}"),
        }
    }

    fn media_plan_gui(&mut self) {
        if self.media_demo {
            self.status =
                "Demo media preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.media_blocked {
            self.status = format!("App-detail file refused ({blocked}); not overwriting it.");
            return;
        }
        if !self.media_plan_armed {
            match self.app_detail.declare_plan(&self.selected) {
                Ok(_) => {
                    self.media_plan_armed = true;
                    self.status = format!(
                        "Review the declaration plan for {}, then confirm to record a telemetry not-collected privacy declaration locally. Nothing is verified, published or granted.",
                        self.selected
                    );
                }
                Err(e) => self.status = format!("App detail refused: {e}"),
            }
            return;
        }
        self.media_plan_armed = false;
        let result = self
            .app_detail
            .record_privacy(PrivacyDeclaration {
                app_id: self.selected.clone(),
                category: "telemetry".into(),
                use_: PrivacyUse::NotCollected,
                purpose: String::new(),
            })
            .and_then(|line| save_app_detail(&self.home, &self.app_detail).map(|_| line));
        match result {
            Ok(line) => {
                self.status =
                    format!("Recorded {line} (declaration only; nothing verified or granted)")
            }
            Err(e) => self.status = format!("App detail refused: {e}"),
        }
    }

    fn seed_media_demo(&mut self) {
        self.persisted = false;
        self.media_demo = true;
        self.app_detail = AppDetail::demo();
        self.selected = "com.example.photo-editor".into();
        self.view = View::Detail;
        self.open_media_dialog();
        self.status =
            "Demo media preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_compat_dialog(&mut self) {
        self.compat_dialog = true;
        self.compat_plan_armed = false;
        self.status = self.t("compat_status").to_string();
        self.pending_focus = Some("compat-record".into());
    }

    fn compat_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("compat_note").to_string()];
        if let Some(blocked) = &self.compat_blocked {
            lines.push(format!(
                "Compat file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.push(self.compat_book.summary());
        if let Some(device) = &self.compat_book.device {
            lines.push(device.line());
        }
        for requirements in &self.compat_book.requirements {
            let verdict = match &self.compat_book.device {
                Some(device) if requirements.is_compatible(device) => {
                    "compatible on recorded facts"
                }
                Some(_) => "not compatible (see check for blockers)",
                None => "no device recorded",
            };
            lines.push(format!("{}: {verdict}", requirements.app_id));
        }
        if let Ok(plan) = self.compat_book.check_plan(&self.selected) {
            lines.extend(plan);
        }
        lines
    }

    fn compat_record_gui(&mut self) {
        if self.compat_demo {
            self.status =
                "Demo compat preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.compat_blocked {
            self.status = format!("Compat file refused ({blocked}); not overwriting it.");
            return;
        }
        // Record the catalog size as both download and
        // install size (labelled as such); exact
        // requirements and the device profile arrive via
        // the CLI/agent over the same model. An unknown
        // catalog size refuses rather than inventing one.
        let Some(bytes) = self
            .catalog
            .get(&self.selected)
            .and_then(|e| e.size_bytes)
            .filter(|b| *b > 0)
        else {
            self.status = format!(
                "Compat refused: catalog size for {} is unknown; record exact requirements via --compat-require",
                self.selected
            );
            return;
        };
        let result = self
            .compat_book
            .record_requirements(AppRequirements {
                app_id: self.selected.clone(),
                os: "CrabbyOS".into(),
                min_os_version: (0, 1, 0),
                archs: vec!["x86_64".into(), "aarch64".into()],
                download_bytes: bytes,
                install_bytes: bytes,
                min_ram_mb: 512,
                min_display_w: 1024,
                min_display_h: 600,
                requires_touch: false,
            })
            .and_then(|line| save_compat(&self.home, &self.compat_book).map(|_| line));
        match result {
            Ok(line) => {
                self.status = format!(
                    "Recorded {line} (catalog size for download and install; refine via --compat-require, nothing downloaded or installed)"
                )
            }
            Err(e) => self.status = format!("Compat refused: {e}"),
        }
    }

    fn compat_plan_gui(&mut self) {
        if self.compat_demo {
            self.status =
                "Demo compat preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.compat_blocked {
            self.status = format!("Compat file refused ({blocked}); not overwriting it.");
            return;
        }
        if !self.compat_plan_armed {
            match self.compat_book.check_plan(&self.selected) {
                Ok(_) => {
                    self.compat_plan_armed = true;
                    self.status = format!(
                        "Review the compatibility check for {}, then confirm to show the verdict. Recorded facts only; nothing is downloaded, installed or probed.",
                        self.selected
                    );
                }
                Err(e) => self.status = format!("Compat refused: {e}"),
            }
            return;
        }
        self.compat_plan_armed = false;
        match self.compat_book.check_plan(&self.selected) {
            Ok(lines) => {
                self.status = lines
                    .iter()
                    .find(|l| {
                        l.starts_with("Compatible on recorded facts")
                            || l.starts_with("Not compatible")
                    })
                    .cloned()
                    .unwrap_or_else(|| lines.join(" "));
            }
            Err(e) => self.status = format!("Compat refused: {e}"),
        }
    }

    fn seed_compat_demo(&mut self) {
        self.persisted = false;
        self.compat_demo = true;
        self.compat_book = CompatBook::demo();
        self.selected = "com.example.photo-editor".into();
        self.view = View::Detail;
        self.open_compat_dialog();
        self.status =
            "Demo compat preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_editorial_dialog(&mut self) {
        self.editorial_dialog = true;
        self.editorial_plan_armed = false;
        self.status = self.t("editorial_status").to_string();
        self.pending_focus = Some("editorial-record".into());
    }

    fn editorial_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("editorial_note").to_string()];
        if let Some(blocked) = &self.editorial_blocked {
            lines.push(format!(
                "Editorial file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.editorial_book.lines(6));
        lines
    }

    /// Add the selected app to the local "field-work"
    /// draft, creating that draft first when absent.
    /// Demo refuses; nothing is published.
    fn editorial_record_gui(&mut self) {
        if self.editorial_demo {
            self.status =
                "Demo editorial preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.editorial_blocked {
            self.status = format!("Editorial file refused ({blocked}); not overwriting it.");
            return;
        }
        if self.editorial_book.get("field-work").is_none() {
            if let Err(e) = self.editorial_book.record(Collection {
                id: "field-work".into(),
                title: "Field work".into(),
                curator: "Local editor".into(),
                blurb: String::new(),
                app_ids: Vec::new(),
                featured: false,
                state: CollectionState::Draft,
            }) {
                self.status = format!("Editorial refused: {e}");
                return;
            }
        }
        let selected = self.selected.clone();
        let result = self
            .editorial_book
            .add_app("field-work", &selected)
            .and_then(|lines| save_editorial(&self.home, &self.editorial_book).map(|_| lines));
        match result {
            Ok(lines) => {
                self.status = format!(
                    "{} (local draft only; nothing published)",
                    lines.first().cloned().unwrap_or_default()
                )
            }
            Err(e) => self.status = format!("Editorial refused: {e}"),
        }
    }

    /// Two-step publish plan for the first draft (or first
    /// collection). Demo refuses; plan only.
    fn editorial_plan_gui(&mut self) {
        if self.editorial_demo {
            self.status =
                "Demo editorial preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.editorial_blocked {
            self.status = format!("Editorial file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(collection) = self
            .editorial_book
            .collections
            .iter()
            .find(|c| c.state == CollectionState::Draft)
            .or_else(|| self.editorial_book.collections.first())
        else {
            self.status =
                "Editorial refused: no collections recorded yet; record one via --editorial-record"
                    .into();
            return;
        };
        let id = collection.id.clone();
        if !self.editorial_plan_armed {
            match self.editorial_book.publish_plan(&id) {
                Ok(_) => {
                    self.editorial_plan_armed = true;
                    self.status = format!(
                        "Review the publish plan for collection {id:?}, then confirm to show readiness. Local only; nothing is published to a server."
                    );
                }
                Err(e) => self.status = format!("Editorial refused: {e}"),
            }
            return;
        }
        self.editorial_plan_armed = false;
        match self.editorial_book.publish_plan(&id) {
            Ok(lines) => {
                self.status = lines
                    .iter()
                    .find(|l| l.starts_with("Ready") || l.starts_with("Not ready"))
                    .cloned()
                    .unwrap_or_else(|| lines.join(" "));
            }
            Err(e) => self.status = format!("Editorial refused: {e}"),
        }
    }

    fn seed_editorial_demo(&mut self) {
        self.persisted = false;
        self.editorial_demo = true;
        self.editorial_book = EditorialBook::demo();
        self.selected = "com.example.photo-editor".into();
        self.view = View::Detail;
        self.open_editorial_dialog();
        self.status =
            "Demo editorial preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_parental_dialog(&mut self) {
        self.parental_dialog = true;
        self.parental_plan_armed = false;
        self.status = self.t("parental_status").to_string();
        self.pending_focus = Some("parental-record".into());
    }

    fn parental_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("parental_note").to_string()];
        if let Some(blocked) = &self.parental_blocked {
            lines.push(format!(
                "Parental file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.parental_book.lines(6));
        if let Some(profile) = self.parental_book.profiles.first() {
            if let Ok(check) = self.parental_book.check(&profile.name, &self.selected) {
                lines.extend(check);
            }
        }
        lines
    }

    /// Request approval for the selected app under the
    /// first recorded profile. Demo refuses; a missing
    /// profile/rating refuses rather than inventing one.
    fn parental_record_gui(&mut self) {
        if self.parental_demo {
            self.status =
                "Demo parental preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.parental_blocked {
            self.status = format!("Parental file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(profile) = self.parental_book.profiles.first().map(|p| p.name.clone()) else {
            self.status =
                "Parental refused: no family profile recorded; record one via --parental-profile"
                    .into();
            return;
        };
        let selected = self.selected.clone();
        let result = self
            .parental_book
            .request_approval(&profile, &selected)
            .and_then(|lines| save_parental(&self.home, &self.parental_book).map(|_| lines));
        match result {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Parental refused: {e}"),
        }
    }

    /// Two-step gate check for the selected app under the
    /// first recorded profile. Demo refuses.
    fn parental_plan_gui(&mut self) {
        if self.parental_demo {
            self.status =
                "Demo parental preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.parental_blocked {
            self.status = format!("Parental file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(profile) = self.parental_book.profiles.first().map(|p| p.name.clone()) else {
            self.status =
                "Parental refused: no family profile recorded; record one via --parental-profile"
                    .into();
            return;
        };
        if !self.parental_plan_armed {
            match self.parental_book.check(&profile, &self.selected) {
                Ok(_) => {
                    self.parental_plan_armed = true;
                    self.status = format!(
                        "Review the parental check for {} under profile {profile:?}, then confirm to show the verdict. Recorded facts only; nothing is installed or bought.",
                        self.selected
                    );
                }
                Err(e) => self.status = format!("Parental refused: {e}"),
            }
            return;
        }
        self.parental_plan_armed = false;
        match self.parental_book.check(&profile, &self.selected) {
            Ok(lines) => {
                self.status = lines
                    .iter()
                    .find(|l| l.starts_with("Allowed") || l.starts_with("Blocked"))
                    .cloned()
                    .unwrap_or_else(|| lines.join(" "));
            }
            Err(e) => self.status = format!("Parental refused: {e}"),
        }
    }

    fn seed_parental_demo(&mut self) {
        self.persisted = false;
        self.parental_demo = true;
        self.parental_book = ParentalBook::demo();
        self.selected = "com.example.arena".into();
        self.view = View::Detail;
        self.open_parental_dialog();
        self.status =
            "Demo parental preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_preorder_dialog(&mut self) {
        self.preorder_dialog = true;
        self.preorder_plan_armed = false;
        self.status = self.t("preorder_status").to_string();
        self.pending_focus = Some("preorder-record".into());
    }

    fn preorder_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("preorder_note").to_string()];
        if let Some(blocked) = &self.preorder_blocked {
            lines.push(format!(
                "Preorder file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.preorder_book.lines(6));
        lines
    }

    /// Reserve the selected app, recording a local open
    /// offer for it first when none exists. Demo refuses;
    /// nothing is charged.
    fn preorder_record_gui(&mut self) {
        if self.preorder_demo {
            self.status =
                "Demo preorder preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.preorder_blocked {
            self.status = format!("Preorder file refused ({blocked}); not overwriting it.");
            return;
        }
        let selected = self.selected.clone();
        if self.preorder_book.get(&selected).is_none() {
            if let Err(e) = self.preorder_book.record_offer(Offer {
                app_id: selected.clone(),
                title: selected.clone(),
                release_date: "2027-06-01".into(),
                price_cents: 1999,
                deposit_cents: 0,
                currency: "USD".into(),
                state: OfferState::Open,
            }) {
                self.status = format!("Preorder refused: {e}");
                return;
            }
        }
        let result = self
            .preorder_book
            .reserve(&selected, "standard", false)
            .and_then(|lines| save_preorder(&self.home, &self.preorder_book).map(|_| lines));
        match result {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Preorder refused: {e}"),
        }
    }

    /// Two-step release plan for the selected app (or the
    /// first offer). Demo refuses; plan only.
    fn preorder_plan_gui(&mut self) {
        if self.preorder_demo {
            self.status =
                "Demo preorder preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.preorder_blocked {
            self.status = format!("Preorder file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(offer) = self
            .preorder_book
            .get(&self.selected)
            .or_else(|| self.preorder_book.offers.first())
        else {
            self.status =
                "Preorder refused: no offers recorded yet; record one via --preorder-offer".into();
            return;
        };
        let app_id = offer.app_id.clone();
        // Civil date from unix days (Howard Hinnant's
        // algorithm), so the plan compares against today.
        let days = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 86_400)
            .unwrap_or(0)) as i64;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if month <= 2 { y + 1 } else { y };
        let today = format!("{year:04}-{month:02}-{day:02}");
        if !self.preorder_plan_armed {
            match self.preorder_book.release_plan(&app_id, &today) {
                Ok(_) => {
                    self.preorder_plan_armed = true;
                    self.status = format!(
                        "Review the release plan for {app_id:?}, then confirm to show readiness. Local only; nothing is charged or downloaded."
                    );
                }
                Err(e) => self.status = format!("Preorder refused: {e}"),
            }
            return;
        }
        self.preorder_plan_armed = false;
        match self.preorder_book.release_plan(&app_id, &today) {
            Ok(lines) => {
                self.status = lines
                    .iter()
                    .find(|l| l.contains("due on release") || l.contains("No live"))
                    .cloned()
                    .unwrap_or_else(|| lines.join(" "));
            }
            Err(e) => self.status = format!("Preorder refused: {e}"),
        }
    }

    fn seed_preorder_demo(&mut self) {
        self.persisted = false;
        self.preorder_demo = true;
        self.preorder_book = PreorderBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_preorder_dialog();
        self.status =
            "Demo preorder preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_addons_dialog(&mut self) {
        self.addons_dialog = true;
        self.addons_plan_armed = false;
        self.status = self.t("addons_status").to_string();
        self.pending_focus = Some("addons-record".into());
    }

    fn addons_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("addons_note").to_string()];
        if let Some(blocked) = &self.addons_blocked {
            lines.push(format!(
                "Addons file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.addons_book.lines(6));
        lines
    }

    /// Wishlist the first listed addon for the selected
    /// app, recording one first when none exists. Demo
    /// refuses; nothing is bought.
    fn addons_record_gui(&mut self) {
        if self.addons_demo {
            self.status =
                "Demo addons preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.addons_blocked {
            self.status = format!("Addons file refused ({blocked}); not overwriting it.");
            return;
        }
        let selected = self.selected.clone();
        if !self
            .addons_book
            .addons
            .iter()
            .any(|a| a.app_id.eq_ignore_ascii_case(&selected))
        {
            if let Err(e) = self.addons_book.record_addon(Addon {
                id: format!("{selected}-extra"),
                app_id: selected.clone(),
                title: "Extra content".into(),
                kind: AddonKind::ContentPack,
                price_cents: 499,
                currency: "USD".into(),
                requires_version: "1.0".into(),
                state: AddonState::Listed,
            }) {
                self.status = format!("Addons refused: {e}");
                return;
            }
        }
        let Some(addon_id) = self
            .addons_book
            .addons
            .iter()
            .find(|a| a.app_id.eq_ignore_ascii_case(&selected) && a.state == AddonState::Listed)
            .map(|a| a.id.clone())
        else {
            self.status =
                "Addons refused: no listed addon for the selected app; record one via --addon-record"
                    .into();
            return;
        };
        let result = self
            .addons_book
            .set_ownership(&addon_id, OwnershipState::Wishlist)
            .and_then(|lines| save_addons(&self.home, &self.addons_book).map(|_| lines));
        match result {
            Ok(lines) => {
                self.status = lines.first().cloned().unwrap_or_default();
            }
            Err(e) => self.status = format!("Addons refused: {e}"),
        }
    }

    /// Two-step complete-the-collection quote for the
    /// selected app (or the first addon's base app).
    /// Demo refuses; quote only.
    fn addons_plan_gui(&mut self) {
        if self.addons_demo {
            self.status =
                "Demo addons preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.addons_blocked {
            self.status = format!("Addons file refused ({blocked}); not overwriting it.");
            return;
        }
        let app_id = if self
            .addons_book
            .addons
            .iter()
            .any(|a| a.app_id.eq_ignore_ascii_case(&self.selected))
        {
            self.selected.clone()
        } else if let Some(first) = self.addons_book.addons.first() {
            first.app_id.clone()
        } else {
            self.status =
                "Addons refused: no addons recorded yet; record one via --addon-record".into();
            return;
        };
        if !self.addons_plan_armed {
            match self.addons_book.collection_quote(&app_id) {
                Ok(_) => {
                    self.addons_plan_armed = true;
                    self.status = format!(
                        "Review the collection quote for {app_id:?}, then confirm to show the total. Local only; nothing is bought."
                    );
                }
                Err(e) => self.status = format!("Addons refused: {e}"),
            }
            return;
        }
        self.addons_plan_armed = false;
        match self.addons_book.collection_quote(&app_id) {
            Ok(lines) => {
                self.status = lines
                    .iter()
                    .find(|l| {
                        l.starts_with("Total to complete") || l.starts_with("Collection complete")
                    })
                    .cloned()
                    .unwrap_or_else(|| lines.join(" "));
            }
            Err(e) => self.status = format!("Addons refused: {e}"),
        }
    }

    fn seed_addons_demo(&mut self) {
        self.persisted = false;
        self.addons_demo = true;
        self.addons_book = AddonsBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_addons_dialog();
        self.status =
            "Demo addons preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_notes_diff_dialog(&mut self) {
        self.notes_diff_dialog = true;
        self.notes_diff_plan_armed = false;
        self.status = self.t("notes_diff_status").to_string();
        self.pending_focus = Some("notes-diff-record".into());
    }

    fn notes_diff_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("notes_diff_note").to_string()];
        if let Some(blocked) = &self.notes_diff_blocked {
            lines.push(format!(
                "Update-notes-diff file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.notes_diff_book.lines(8));
        lines
    }

    /// Record an example feature note on the new side.
    /// Demo refuses; nothing is downloaded or installed.
    fn notes_diff_record_gui(&mut self) {
        if self.notes_diff_demo {
            self.status =
                "Demo notes-diff preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.notes_diff_blocked {
            self.status =
                format!("Update-notes-diff file refused ({blocked}); not overwriting it.");
            return;
        }
        let result = self
            .notes_diff_book
            .apply_record("feature|Panel check note")
            .and_then(|lines| {
                save_update_notes_diff(&self.home, &self.notes_diff_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Notes diff refused: {e}"),
        }
    }

    /// Two-step diff summary. Demo refuses; summary only.
    fn notes_diff_plan_gui(&mut self) {
        if self.notes_diff_demo {
            self.status =
                "Demo notes-diff preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if !self.notes_diff_plan_armed {
            self.notes_diff_plan_armed = true;
            self.status = format!(
                "Review the notes diff for {:?} {} -> {}, then confirm to show the summary. Local only; nothing is installed.",
                self.notes_diff_book.app_id,
                self.notes_diff_book.from_version,
                self.notes_diff_book.to_version
            );
            return;
        }
        self.notes_diff_plan_armed = false;
        self.status = self.notes_diff_book.summary();
    }

    fn seed_notes_diff_demo(&mut self) {
        self.persisted = false;
        self.notes_diff_demo = true;
        self.notes_diff_book = UpdateNotesDiffBook::demo();
        self.selected = "com.example.field-notes".into();
        self.view = View::Detail;
        self.open_notes_diff_dialog();
        self.status =
            "Demo notes-diff preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_grants_dialog(&mut self) {
        self.grants_dialog = true;
        self.grants_plan_armed = false;
        self.status = self.t("grants_status").to_string();
        self.pending_focus = Some("grants-record".into());
    }

    fn grants_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("grants_note").to_string()];
        if let Some(blocked) = &self.grants_blocked {
            lines.push(format!(
                "Sandbox-grants file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.grants_book.lines(8));
        lines
    }

    /// Request (pending) location access for the selected
    /// app. Demo refuses; no live host grant is issued.
    fn grants_record_gui(&mut self) {
        if self.grants_demo {
            self.status =
                "Demo sandbox-grants preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.grants_blocked {
            self.status = format!("Sandbox-grants file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|location|read|pending|0", self.selected);
        let result = self
            .grants_book
            .apply_record(&spec)
            .and_then(|lines| save_sandbox_grants(&self.home, &self.grants_book).map(|_| lines));
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Sandbox grants refused: {e}"),
        }
    }

    /// Two-step grant findings. Demo refuses; findings only.
    fn grants_plan_gui(&mut self) {
        if self.grants_demo {
            self.status =
                "Demo sandbox-grants preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if !self.grants_plan_armed {
            self.grants_plan_armed = true;
            self.status =
                "Review the recorded sandbox grants, then confirm to show findings. Local decisions only; no live grant."
                    .into();
            return;
        }
        self.grants_plan_armed = false;
        let findings = self.grants_book.findings(0);
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.grants_book.summary());
    }

    fn seed_grants_demo(&mut self) {
        self.persisted = false;
        self.grants_demo = true;
        self.grants_book = SandboxGrantsBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_grants_dialog();
        self.status =
            "Demo sandbox-grants preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_responses_dialog(&mut self) {
        self.responses_dialog = true;
        self.responses_plan_armed = false;
        self.status = self.t("responses_status").to_string();
        self.pending_focus = Some("responses-record".into());
    }

    fn responses_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("responses_note").to_string()];
        if let Some(blocked) = &self.responses_blocked {
            lines.push(format!(
                "Developer-responses file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.responses_book.lines(8));
        lines
    }

    /// Draft a fix-coming response to the oldest
    /// unanswered review. Demo refuses; nothing publishes.
    fn responses_record_gui(&mut self) {
        if self.responses_demo {
            self.status =
                "Demo developer-responses preview (in-memory only): recording is disabled and nothing persists or publishes"
                    .into();
            return;
        }
        if let Some(blocked) = &self.responses_blocked {
            self.status =
                format!("Developer-responses file refused ({blocked}); not overwriting it.");
            return;
        }
        let Some(entry) = self
            .responses_book
            .entries
            .iter()
            .find(|e| e.state == "unanswered")
        else {
            self.status = "No unanswered review recorded; nothing to draft.".into();
            return;
        };
        let spec = format!("respond:{}:fix-coming:-", entry.review_id);
        let result = self
            .responses_book
            .apply_record(&spec)
            .and_then(|lines| save_dev_responses(&self.home, &self.responses_book).map(|_| lines));
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Developer responses refused: {e}"),
        }
    }

    /// Two-step response audit. Demo refuses.
    fn responses_plan_gui(&mut self) {
        if self.responses_demo {
            self.status =
                "Demo developer-responses preview (in-memory only): recording is disabled and nothing persists or publishes"
                    .into();
            return;
        }
        if !self.responses_plan_armed {
            self.responses_plan_armed = true;
            self.status =
                "Review the recorded developer responses, then confirm to show the audit. Local only; nothing publishes."
                    .into();
            return;
        }
        self.responses_plan_armed = false;
        let findings = self.responses_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.responses_book.summary());
    }

    fn seed_responses_demo(&mut self) {
        self.persisted = false;
        self.responses_demo = true;
        self.responses_book = DevResponsesBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_responses_dialog();
        self.status =
            "Demo developer-responses preview (in-memory only): recording is disabled and nothing persists or publishes"
                .into();
    }

    fn open_facets_dialog(&mut self) {
        self.facets_dialog = true;
        self.facets_plan_armed = false;
        self.status = self.t("facets_status").to_string();
        self.pending_focus = Some("facets-record".into());
    }

    fn facets_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("facets_note").to_string()];
        if let Some(blocked) = &self.facets_blocked {
            lines.push(format!(
                "Search-facets file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.facets_book.lines(8));
        lines
    }

    /// Record the selected app as a facet entry. Demo
    /// refuses; no server is searched.
    fn facets_record_gui(&mut self) {
        if self.facets_demo {
            self.status =
                "Demo search-facets preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if let Some(blocked) = &self.facets_blocked {
            self.status = format!("Search-facets file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!(
            "{}|productivity|45|0|50|everyone|windows,linux",
            self.selected
        );
        let result = self
            .facets_book
            .apply_record(&spec)
            .and_then(|lines| save_search_facets(&self.home, &self.facets_book).map(|_| lines));
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Search facets refused: {e}"),
        }
    }

    /// Two-step facet counts. Demo refuses.
    fn facets_plan_gui(&mut self) {
        if self.facets_demo {
            self.status =
                "Demo search-facets preview (in-memory only): recording is disabled and nothing persists"
                    .into();
            return;
        }
        if !self.facets_plan_armed {
            self.facets_plan_armed = true;
            self.status =
                "Review the recorded catalog entries, then confirm to show facet counts. Local model only; no server searched."
                    .into();
            return;
        }
        self.facets_plan_armed = false;
        let counts = self.facets_book.facet_counts(&FacetFilter::default());
        self.status = counts
            .first()
            .cloned()
            .unwrap_or_else(|| self.facets_book.summary());
    }

    fn seed_facets_demo(&mut self) {
        self.persisted = false;
        self.facets_demo = true;
        self.facets_book = SearchFacetsBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_facets_dialog();
        self.status =
            "Demo search-facets preview (in-memory only): recording is disabled and nothing persists"
                .into();
    }

    fn open_bundle_depth_dialog(&mut self) {
        self.bundle_depth_dialog = true;
        self.bundle_depth_plan_armed = false;
        self.status = self.t("bundle_depth_status").to_string();
        self.pending_focus = Some("bundle-depth-record".into());
    }

    fn bundle_depth_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("bundle_depth_note").to_string()];
        if let Some(blocked) = &self.bundle_depth_blocked {
            lines.push(format!(
                "Bundle-depth file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.bundle_depth_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only; no checkout, refund or gift executed.
    fn bundle_depth_record_gui(&mut self) {
        if self.bundle_depth_demo {
            self.status = "Demo bundle-depth preview (in-memory only): recording is disabled and nothing persists, charges, refunds or gifts".into();
            return;
        }
        if let Some(blocked) = &self.bundle_depth_blocked {
            self.status = format!("Bundle-depth file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = if let Some(entry) = self
            .bundle_depth_book
            .entries
            .iter()
            .find(|e| e.state == "update-pending")
        {
            format!("apply-update:{}", entry.bundle_id)
        } else if let Some(entry) = self
            .bundle_depth_book
            .entries
            .iter()
            .find(|e| e.state == "gift-pending")
        {
            format!("confirm-gift:{}", entry.bundle_id)
        } else {
            self.status = "No pending bundle update or gift recorded; nothing to apply.".into();
            return;
        };
        let result = self
            .bundle_depth_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_bundle_depth(&self.home, &self.bundle_depth_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Bundle depth refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn bundle_depth_plan_gui(&mut self) {
        if self.bundle_depth_demo {
            self.status = "Demo bundle-depth preview (in-memory only): recording is disabled and nothing persists, charges, refunds or gifts".into();
            return;
        }
        if !self.bundle_depth_plan_armed {
            self.bundle_depth_plan_armed = true;
            self.status = "Review the recorded bundles, then confirm to show the bundle audit. Local model only; nothing is charged, refunded or sent.".into();
            return;
        }
        self.bundle_depth_plan_armed = false;
        let findings = self.bundle_depth_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.bundle_depth_book.summary());
    }

    fn seed_bundle_depth_demo(&mut self) {
        self.persisted = false;
        self.bundle_depth_demo = true;
        self.bundle_depth_book = BundleDepthBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_bundle_depth_dialog();
        self.status = "Demo bundle-depth preview (in-memory only): recording is disabled and nothing persists, charges, refunds or gifts".into();
    }

    fn open_region_pricing_dialog(&mut self) {
        self.region_pricing_dialog = true;
        self.region_pricing_plan_armed = false;
        self.status = self.t("region_status").to_string();
        self.pending_focus = Some("region-record".into());
    }

    fn region_pricing_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("region_note").to_string()];
        if let Some(blocked) = &self.region_pricing_blocked {
            lines.push(format!(
                "Region-pricing file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.region_pricing_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only; conversions are estimates, nothing charged.
    fn region_pricing_record_gui(&mut self) {
        if self.region_pricing_demo {
            self.status = "Demo region-pricing preview (in-memory only): recording is disabled and nothing persists or charges".into();
            return;
        }
        if let Some(blocked) = &self.region_pricing_blocked {
            self.status = format!("Region-pricing file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|IN|INR|149900|yes|yes|12", self.selected);
        let result = self
            .region_pricing_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_region_pricing(&self.home, &self.region_pricing_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Region pricing refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn region_pricing_plan_gui(&mut self) {
        if self.region_pricing_demo {
            self.status = "Demo region-pricing preview (in-memory only): recording is disabled and nothing persists or charges".into();
            return;
        }
        if !self.region_pricing_plan_armed {
            self.region_pricing_plan_armed = true;
            self.status = "Review the recorded region prices, then confirm to show the price audit. Local model only; conversions are estimates.".into();
            return;
        }
        self.region_pricing_plan_armed = false;
        let findings = self.region_pricing_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.region_pricing_book.summary());
    }

    fn seed_region_pricing_demo(&mut self) {
        self.persisted = false;
        self.region_pricing_demo = true;
        self.region_pricing_book = RegionPricingBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_region_pricing_dialog();
        self.status = "Demo region-pricing preview (in-memory only): recording is disabled and nothing persists or charges".into();
    }

    fn open_subscriptions_dialog(&mut self) {
        self.subscriptions_dialog = true;
        self.subscriptions_plan_armed = false;
        self.status = self.t("subs_status").to_string();
        self.pending_focus = Some("subs-record".into());
    }

    fn subscriptions_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("subs_note").to_string()];
        if let Some(blocked) = &self.subscriptions_blocked {
            lines.push(format!(
                "Subscriptions file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.subscriptions_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model
    /// only; nothing charged, renewed or cancelled.
    fn subscriptions_record_gui(&mut self) {
        if self.subscriptions_demo {
            self.status = "Demo subscriptions preview (in-memory only): recording is disabled and nothing persists, charges or renews".into();
            return;
        }
        if let Some(blocked) = &self.subscriptions_blocked {
            self.status = format!("Subscriptions file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|Pro|monthly|999|USD|active|21000|yes|1", self.selected);
        let result = self
            .subscriptions_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_subscriptions(&self.home, &self.subscriptions_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Subscriptions refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn subscriptions_plan_gui(&mut self) {
        if self.subscriptions_demo {
            self.status = "Demo subscriptions preview (in-memory only): recording is disabled and nothing persists, charges or renews".into();
            return;
        }
        if !self.subscriptions_plan_armed {
            self.subscriptions_plan_armed = true;
            self.status = "Review the recorded subscriptions, then confirm to show the lifecycle audit. Local model only; nothing is charged or renewed.".into();
            return;
        }
        self.subscriptions_plan_armed = false;
        let findings = self.subscriptions_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.subscriptions_book.summary());
    }

    fn seed_subscriptions_demo(&mut self) {
        self.persisted = false;
        self.subscriptions_demo = true;
        self.subscriptions_book = SubscriptionsBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_subscriptions_dialog();
        self.status = "Demo subscriptions preview (in-memory only): recording is disabled and nothing persists, charges or renews".into();
    }

    fn open_update_scheduling_dialog(&mut self) {
        self.update_scheduling_dialog = true;
        self.update_scheduling_plan_armed = false;
        self.status = self.t("upd_sched_status").to_string();
        self.pending_focus = Some("upd-sched-record".into());
    }

    fn update_scheduling_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("upd_sched_note").to_string()];
        if let Some(blocked) = &self.update_scheduling_blocked {
            lines.push(format!(
                "Update scheduling file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.update_scheduling_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only.
    fn update_scheduling_record_gui(&mut self) {
        if self.update_scheduling_demo {
            self.status = "Demo update-scheduling preview (in-memory only): recording is disabled and nothing persists, downloads or installs".into();
            return;
        }
        if let Some(blocked) = &self.update_scheduling_blocked {
            self.status =
                format!("Update scheduling file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|02:00-04:00|block|50|auto|21011", self.selected);
        let result = self
            .update_scheduling_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_update_scheduling(&self.home, &self.update_scheduling_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Update scheduling refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn update_scheduling_plan_gui(&mut self) {
        if self.update_scheduling_demo {
            self.status = "Demo update-scheduling preview (in-memory only): recording is disabled and nothing persists, downloads or installs".into();
            return;
        }
        if !self.update_scheduling_plan_armed {
            self.update_scheduling_plan_armed = true;
            self.status = "Review the recorded update schedules, then confirm to show the scheduling audit. Local model only; nothing is downloaded or installed.".into();
            return;
        }
        self.update_scheduling_plan_armed = false;
        let findings = self.update_scheduling_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.update_scheduling_book.summary());
    }

    fn seed_update_scheduling_demo(&mut self) {
        self.persisted = false;
        self.update_scheduling_demo = true;
        self.update_scheduling_book = UpdateSchedulingBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_update_scheduling_dialog();
        self.status = "Demo update-scheduling preview (in-memory only): recording is disabled and nothing persists, downloads or installs".into();
    }

    fn open_download_history_dialog(&mut self) {
        self.download_history_dialog = true;
        self.download_history_plan_armed = false;
        self.status = self.t("dl_hist_status").to_string();
        self.pending_focus = Some("dl-hist-record".into());
    }

    fn download_history_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("dl_hist_note").to_string()];
        if let Some(blocked) = &self.download_history_blocked {
            lines.push(format!(
                "Download history file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.download_history_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only.
    fn download_history_record_gui(&mut self) {
        if self.download_history_demo {
            self.status = "Demo download-history preview (in-memory only): recording is disabled and nothing persists, is downloaded or deleted".into();
            return;
        }
        if let Some(blocked) = &self.download_history_blocked {
            self.status = format!("Download history file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|1.0.0|21020|64|completed|yes", self.selected);
        let result = self
            .download_history_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_download_history(&self.home, &self.download_history_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Download history refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn download_history_plan_gui(&mut self) {
        if self.download_history_demo {
            self.status = "Demo download-history preview (in-memory only): recording is disabled and nothing persists, is downloaded or deleted".into();
            return;
        }
        if !self.download_history_plan_armed {
            self.download_history_plan_armed = true;
            self.status = "Review the recorded download history, then confirm to show the history audit. Local model only; nothing is downloaded or deleted.".into();
            return;
        }
        self.download_history_plan_armed = false;
        let findings = self.download_history_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.download_history_book.summary());
    }

    fn seed_download_history_demo(&mut self) {
        self.persisted = false;
        self.download_history_demo = true;
        self.download_history_book = DownloadHistoryBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_download_history_dialog();
        self.status = "Demo download-history preview (in-memory only): recording is disabled and nothing persists, is downloaded or deleted".into();
    }

    fn open_ratings_histogram_dialog(&mut self) {
        self.ratings_histogram_dialog = true;
        self.ratings_histogram_plan_armed = false;
        self.status = self.t("ratings_hist_status").to_string();
        self.pending_focus = Some("ratings-hist-record".into());
    }
    fn ratings_histogram_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("ratings_hist_note").to_string()];
        if let Some(blocked) = &self.ratings_histogram_blocked {
            lines.push(format!(
                "Ratings histogram file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.ratings_histogram_book.lines(8));
        lines
    }
    fn ratings_histogram_record_gui(&mut self) {
        if self.ratings_histogram_demo {
            self.status = "Demo ratings-histogram preview (in-memory only): recording is disabled and nothing persists or is fetched".into();
            return;
        }
        if let Some(blocked) = &self.ratings_histogram_blocked {
            self.status =
                format!("Ratings histogram file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("{}|1|2|5|20|60|current", self.selected);
        let result = self
            .ratings_histogram_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_ratings_histogram(&self.home, &self.ratings_histogram_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Ratings histogram refused: {e}"),
        }
    }
    fn ratings_histogram_plan_gui(&mut self) {
        if self.ratings_histogram_demo {
            self.status = "Demo ratings-histogram preview (in-memory only): recording is disabled and nothing persists or is fetched".into();
            return;
        }
        if !self.ratings_histogram_plan_armed {
            self.ratings_histogram_plan_armed = true;
            self.status = "Review the recorded ratings histogram, then confirm to show the histogram audit. Local model only; no rating is fetched.".into();
            return;
        }
        self.ratings_histogram_plan_armed = false;
        self.status = self
            .ratings_histogram_book
            .findings()
            .first()
            .cloned()
            .unwrap_or_else(|| self.ratings_histogram_book.summary());
    }
    fn seed_ratings_histogram_demo(&mut self) {
        self.persisted = false;
        self.ratings_histogram_demo = true;
        self.ratings_histogram_book = RatingsHistogramBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_ratings_histogram_dialog();
        self.status = "Demo ratings-histogram preview (in-memory only): recording is disabled and nothing persists or is fetched".into();
    }
    fn open_developer_verification_dialog(&mut self) {
        self.developer_verification_dialog = true;
        self.developer_verification_plan_armed = false;
        self.status = self.t("dev_verif_status").to_string();
        self.pending_focus = Some("dev-verif-record".into());
    }

    fn developer_verification_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("dev_verif_note").to_string()];
        if let Some(blocked) = &self.developer_verification_blocked {
            lines.push(format!(
                "Developer verification file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.developer_verification_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only.
    fn developer_verification_record_gui(&mut self) {
        if self.developer_verification_demo {
            self.status = "Demo developer-verification preview (in-memory only): recording is disabled and nothing persists or is submitted".into();
            return;
        }
        if let Some(blocked) = &self.developer_verification_blocked {
            self.status =
                format!("Developer verification file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = "privacy|privacy-page-label|submitted|0|trust-safety".to_string();
        let result = self
            .developer_verification_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_developer_verification(&self.home, &self.developer_verification_book)
                    .map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Developer verification refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn developer_verification_plan_gui(&mut self) {
        if self.developer_verification_demo {
            self.status = "Demo developer-verification preview (in-memory only): recording is disabled and nothing persists or is submitted".into();
            return;
        }
        if !self.developer_verification_plan_armed {
            self.developer_verification_plan_armed = true;
            self.status = "Review the recorded verification checklist, then confirm to show the verification audit. Local model only; nothing is submitted.".into();
            return;
        }
        self.developer_verification_plan_armed = false;
        let findings = self.developer_verification_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.developer_verification_book.summary());
    }

    fn seed_developer_verification_demo(&mut self) {
        self.persisted = false;
        self.developer_verification_demo = true;
        self.developer_verification_book = DeveloperVerificationBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_developer_verification_dialog();
        self.status = "Demo developer-verification preview (in-memory only): recording is disabled and nothing persists or is submitted".into();
    }

    fn open_family_approvals_dialog(&mut self) {
        self.family_approvals_dialog = true;
        self.family_approvals_plan_armed = false;
        self.status = self.t("fam_status").to_string();
        self.pending_focus = Some("family-approvals-record".into());
    }

    fn family_approvals_lines(&self) -> Vec<String> {
        let mut lines = vec![self.t("fam_note").to_string()];
        if let Some(blocked) = &self.family_approvals_blocked {
            lines.push(format!(
                "Family approvals file refused ({blocked}); changes will not overwrite it."
            ));
        }
        lines.extend(self.family_approvals_book.lines(8));
        lines
    }

    /// Record the next step. Demo refuses; local model only.
    fn family_approvals_record_gui(&mut self) {
        if self.family_approvals_demo {
            self.status = "Demo family-approvals preview (in-memory only): recording is disabled and nothing persists or is charged".into();
            return;
        }
        if let Some(blocked) = &self.family_approvals_blocked {
            self.status = format!("Family approvals file refused ({blocked}); not overwriting it.");
            return;
        }
        let spec = format!("req-gui|kid|{}|parent|pending|21010|21017|0", self.selected);
        let result = self
            .family_approvals_book
            .apply_record(&spec)
            .and_then(|lines| {
                save_family_approvals(&self.home, &self.family_approvals_book).map(|_| lines)
            });
        match result {
            Ok(lines) => self.status = lines.first().cloned().unwrap_or_default(),
            Err(e) => self.status = format!("Family approvals refused: {e}"),
        }
    }

    /// Two-step audit. Demo refuses.
    fn family_approvals_plan_gui(&mut self) {
        if self.family_approvals_demo {
            self.status = "Demo family-approvals preview (in-memory only): recording is disabled and nothing persists or is charged".into();
            return;
        }
        if !self.family_approvals_plan_armed {
            self.family_approvals_plan_armed = true;
            self.status = "Review the recorded approval requests, then confirm to show the approvals audit. Local model only; nothing is charged.".into();
            return;
        }
        self.family_approvals_plan_armed = false;
        let findings = self.family_approvals_book.findings();
        self.status = findings
            .first()
            .cloned()
            .unwrap_or_else(|| self.family_approvals_book.summary());
    }

    fn seed_family_approvals_demo(&mut self) {
        self.persisted = false;
        self.family_approvals_demo = true;
        self.family_approvals_book = FamilyApprovalsBook::demo();
        self.selected = "com.example.starforge".into();
        self.view = View::Detail;
        self.open_family_approvals_dialog();
        self.status = "Demo family-approvals preview (in-memory only): recording is disabled and nothing persists or is charged".into();
    }

    fn open_host_dialog(&mut self) {
        self.host_probe = Some(probe_real_host_conditions());
        self.host_dialog = true;
        self.status = self.t("host_open_status").to_string();
        self.pending_focus = Some("host-refresh".into());
    }

    fn artifact_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.artifact_note = note;
    }

    fn artifact_downloads_dir() -> Option<PathBuf> {
        // HOME on Unix/macOS, USERPROFILE on Windows.
        ["HOME", "USERPROFILE"]
            .iter()
            .filter_map(std::env::var_os)
            .find(|home| !home.is_empty())
            .map(|home| PathBuf::from(home).join("Downloads"))
    }

    fn open_artifact_dialog(&mut self) {
        self.artifact_pending = None;
        self.artifact_note = String::new();
        if self.artifact_path.trim().is_empty() {
            if let Some(downloads) = Self::artifact_downloads_dir() {
                self.artifact_path = downloads.display().to_string();
            }
        }
        self.artifact_dialog = true;
        self.status = self.t("artifact_open_status").to_string();
        self.pending_focus = Some("artifact-path".into());
    }

    /// What the verified manifest says about the selected
    /// app, or the honest blocker when there is none.
    fn artifact_manifest_line(&self) -> String {
        let name = self
            .catalog
            .get(&self.selected)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| self.selected.clone());
        match self
            .remote_manifest
            .as_ref()
            .and_then(|m| m.entry(&self.selected))
        {
            Some(entry) => format!(
                "{name} v{}: {} byte(s), sha256 {}…",
                entry.version,
                entry.size_bytes,
                &entry.sha256_hex[..entry.sha256_hex.len().min(16)]
            ),
            None => format!(
                "{name}: no signature-verified manifest entry yet (check for updates first); a local file alone is never trusted."
            ),
        }
    }

    /// Picker candidates: regular files in ~/Downloads,
    /// newest first, filtered by the typed text when it does
    /// not already name an existing file. Bounded scan.
    fn artifact_candidates(&self) -> (Vec<String>, usize) {
        let Some(downloads) = Self::artifact_downloads_dir() else {
            return (Vec::new(), 0);
        };
        let typed = self.artifact_path.trim().to_string();
        let filter = if typed.is_empty()
            || std::path::Path::new(&typed).is_file()
            || typed == downloads.display().to_string()
        {
            String::new()
        } else {
            // Filter on the last path component typed.
            typed
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let mut rows: Vec<(std::time::SystemTime, String)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&downloads) {
            for entry in entries.flatten().take(512) {
                let path = entry.path();
                let Ok(md) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if md.file_type().is_symlink() || !md.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !filter.is_empty() && !name.to_ascii_lowercase().contains(&filter) {
                    continue;
                }
                rows.push((
                    md.modified().unwrap_or(std::time::UNIX_EPOCH),
                    path.display().to_string(),
                ));
            }
        }
        rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let total = rows.len();
        (
            rows.into_iter().take(5).map(|(_, path)| path).collect(),
            total,
        )
    }

    /// Verify the picked file against the signed manifest
    /// entry and every install gate. Installs nothing; a
    /// pass arms Confirm install for exactly this app+path.
    fn artifact_verify_action(&mut self) {
        self.artifact_pending = None;
        let app_id = self.selected.clone();
        let path_text = self.artifact_path.trim().to_string();
        if path_text.is_empty() {
            self.artifact_set_note("artifact refused: the file path is empty".into());
            return;
        }
        let Some(manifest) = self.remote_manifest.clone() else {
            self.artifact_set_note(
                "artifact refused: no signature-verified manifest loaded; check for updates first. A local file alone is never trusted."
                    .into(),
            );
            return;
        };
        let Some(entry) = manifest.entry(&app_id).cloned() else {
            self.artifact_set_note(format!(
                "artifact refused: the verified manifest does not list {app_id}."
            ));
            return;
        };
        if entry.offered_revoked() {
            self.artifact_set_note(format!(
                "artifact refused: {} v{} was revoked by the publisher.",
                app_id, entry.version
            ));
            return;
        }
        if let Some(installed) = self.state.installed.get(&app_id) {
            if entry.version <= *installed {
                self.artifact_set_note(format!(
                    "artifact refused: manifest v{} is not newer than installed v{installed} (no downgrade or reinstall from file).",
                    entry.version
                ));
                return;
            }
            // Pin/skip/hold/rollout gate updates here too.
            let offer = UpdateOffer {
                app_id: app_id.clone(),
                installed: installed.clone(),
                available: entry.version.clone(),
                size_bytes: entry.size_bytes,
                release_notes: entry.release_notes.clone(),
                delta_size_bytes: None,
                security_floor: entry.security_floor.clone(),
                installed_revocation: entry.revocation(installed).map(|r| r.reason.clone()),
            };
            let mut policy = self.state.update_policy_for_manifest(&manifest);
            policy.channel = self.channel.clone();
            let decision = evaluate_offer(
                &offer,
                &Channel::parse(&manifest.channel),
                &policy,
                now_unix(),
            );
            if !decision.is_offer() {
                self.artifact_set_note(format!(
                    "artifact refused: update held by policy: {}",
                    decision.label()
                ));
                return;
            }
        }
        let installed_set: Vec<(String, Version)> = self
            .state
            .installed
            .iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let blockers = signed_install_blockers(&entry, &installed_set);
        if !blockers.is_empty() {
            self.artifact_set_note(format!(
                "artifact refused: signed relations block install: {}",
                blockers.join("; ")
            ));
            return;
        }
        let path = PathBuf::from(&path_text);
        let md = match std::fs::symlink_metadata(&path) {
            Ok(md) => md,
            Err(e) => {
                self.artifact_set_note(format!("artifact refused: cannot stat {path_text}: {e}"));
                return;
            }
        };
        if md.file_type().is_symlink() || !md.is_file() {
            self.artifact_set_note(format!(
                "artifact refused: {path_text} is not a regular file (symlinks are not followed)."
            ));
            return;
        }
        if md.len() != entry.size_bytes {
            self.artifact_set_note(format!(
                "artifact refused: {path_text} is {} byte(s), manifest entry is {} byte(s).",
                md.len(),
                entry.size_bytes
            ));
            return;
        }
        // Stream the hash: a signed entry may name a large
        // artifact, and verification must not load it whole.
        let digest = match (|| -> std::io::Result<(String, u64)> {
            use std::io::Read as _;
            let mut file = std::fs::File::open(&path)?;
            let mut hasher = foundation::crypto::Sha256::new();
            let mut buffer = [0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                total = total.saturating_add(read as u64);
                if total > entry.size_bytes {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            Ok((hex_encode(&hasher.finalize()), total))
        })() {
            Ok((digest, total)) if total == entry.size_bytes => digest,
            Ok((_, total)) => {
                self.artifact_set_note(format!(
                    "artifact refused: {path_text} changed while reading ({total} byte(s) read, manifest entry is {} byte(s)).",
                    entry.size_bytes
                ));
                return;
            }
            Err(e) => {
                self.artifact_set_note(format!("artifact refused: cannot read {path_text}: {e}"));
                return;
            }
        };
        if digest != entry.sha256_hex.to_ascii_lowercase() {
            self.artifact_set_note(format!(
                "artifact refused: SHA-256 mismatch for {path_text} (file {digest}, manifest {}).",
                entry.sha256_hex.to_ascii_lowercase()
            ));
            return;
        }
        self.artifact_pending = Some((app_id.clone(), path_text.clone()));
        self.artifact_set_note(format!(
            "verified: {path_text} matches {app_id} v{} ({} byte(s), SHA-256 ok). Press Confirm install to install it; the file is re-verified before staging and is never executed.",
            entry.version, entry.size_bytes
        ));
    }

    fn artifact_confirm_action(&mut self) {
        let Some((app_id, path_text)) = self.artifact_pending.clone() else {
            self.artifact_set_note(
                "verify the file first; confirm installs only a verified file.".into(),
            );
            return;
        };
        if app_id != self.selected || path_text != self.artifact_path.trim() {
            self.artifact_pending = None;
            self.artifact_set_note("app or file changed since verification; verify again.".into());
            return;
        }
        // Re-run every gate at confirm time: manifest, policy,
        // relations, version and file bytes may have changed
        // since the first verification armed this confirm.
        self.artifact_verify_action();
        if self.artifact_pending.as_ref() != Some(&(app_id.clone(), path_text.clone())) {
            return;
        }
        self.artifact_pending = None;
        if self.plan_demo || self.rollback_demo {
            self.artifact_set_note(
                "artifact preview only: nothing was installed or persisted.".into(),
            );
            return;
        }
        let Some(entry) = self
            .remote_manifest
            .as_ref()
            .and_then(|m| m.entry(&app_id))
            .cloned()
        else {
            self.artifact_set_note(
                "artifact refused: the verified manifest entry is gone; check for updates again."
                    .into(),
            );
            return;
        };
        if self.start_verified_local_file(entry, PathBuf::from(&path_text)) {
            self.artifact_dialog = false;
            self.pending_focus = Some("detail-action".into());
        }
    }

    /// Journaled verified install from a local file: same
    /// transaction journal, state machine and completion
    /// recording as the download path; the worker re-reads
    /// and re-verifies the file before staging.
    fn start_verified_local_file(&mut self, entry: ManifestEntry, path: PathBuf) -> bool {
        if self.checking || !self.real_downloading.is_empty() {
            self.artifact_set_note(
                "another store operation is already in progress; wait for it to finish.".into(),
            );
            return false;
        }
        if self.state_blocked {
            self.artifact_set_note(
                "store state file is malformed; refusing to install until it is fixed.".into(),
            );
            return false;
        }
        let app_id = entry.app_id.clone();
        let target = entry.version.clone();
        let journal_from = self.state.installed.get(&app_id).cloned();
        let txn = InstallTxn {
            app_id: app_id.clone(),
            from_version: journal_from,
            to_version: target.clone(),
            sha256_hex: entry.sha256_hex.to_ascii_lowercase(),
            size_bytes: entry.size_bytes,
            started_unix: now_unix(),
        };
        if let Err(e) = begin_install(&self.home, &txn) {
            self.artifact_set_note(format!(
                "refusing to start install for {app_id} v{target}: {e}"
            ));
            return false;
        }
        if let Err(e) = self.store.apply(
            &app_id,
            StoreEvent::RequestInstall {
                target: target.clone(),
                total_bytes: entry.size_bytes,
            },
        ) {
            let _ = abort_install(&self.home, &app_id, &target);
            self.artifact_set_note(format!(
                "refusing to start install for {app_id} v{target}: {e}"
            ));
            return false;
        }
        let _ = self.store.apply(&app_id, StoreEvent::DownloadStarted);
        self.download_secs.insert(app_id.clone(), 0.0);
        self.real_downloading.insert(app_id.clone());
        self.cancel_download.store(false, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.remote_rx = Some(rx);
        let home = self.home.clone();
        self.status = format!(
            "Installing {app_id} v{target} from local file (SHA-256 re-verified before staging)"
        );
        std::thread::spawn(move || {
            let result = std::fs::read(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
                .and_then(|bytes| {
                    stage_artifact_bytes(&entry, &bytes, &home.join("stage"), "local-file")
                        .map_err(|e| e.to_string())
                })
                .and_then(|_staged| {
                    install_staged(&home.join("stage"), &home.join("install"), &entry)
                        .map(|i| i.installed_path.display().to_string())
                        .map_err(|e| e.to_string())
                });
            let _ = tx.send(RemoteMsg::Downloaded(app_id, DownloadKind::Install, result));
        });
        true
    }

    fn open_channel_dialog(&mut self) {
        self.rollback_consent = None;
        self.channel_dialog = true;
        self.status = "Update channel: switch assessment and rollback policy. Esc closes.".into();
    }

    // ------------------------------------------------ batch dialog
    fn batch_demo_active(&self) -> bool {
        self.batch_demo
            || self.rollback_demo
            || self.plan_demo
            || self.audit_demo
            || self.policy_demo
            || self.rollout_demo
            || self.security_demo
            || self.wishlist_demo
            || self.reviews_demo
            || self.queue_demo
            || self.storage_demo
            || self.gift_demo
            || self.sharing_demo
            || self.bundles_demo
            || self.price_demo
            || self.media_demo
            || self.compat_demo
            || self.editorial_demo
            || self.parental_demo
            || self.preorder_demo
            || self.addons_demo
            || self.notes_diff_demo
            || self.grants_demo
            || self.responses_demo
            || self.facets_demo
            || self.bundle_depth_demo
            || self.region_pricing_demo
            || self.subscriptions_demo
            || self.update_scheduling_demo
            || self.download_history_demo
            || self.ratings_histogram_demo
            || self.developer_verification_demo
            || self.family_approvals_demo
    }

    fn pending_journals(&self) -> Vec<&'static str> {
        [
            ("install", txn_path(&self.home).is_file()),
            (
                "install batch",
                install_batch_txn_path(&self.home).is_file(),
            ),
            ("uninstall", uninstall_txn_path(&self.home).is_file()),
        ]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(name, _)| name)
        .collect()
    }

    fn pending_journal_label(&self) -> String {
        let pending = self.pending_journals();
        if pending.is_empty() {
            "no pending journals".into()
        } else {
            format!("pending journal(s): {}", pending.join(", "))
        }
    }

    fn batch_summary(&self) -> String {
        let state = if self.batch_demo_active() {
            "preview fixture: execution and recovery refuse, nothing persists".to_string()
        } else if self.state_blocked {
            "persisted state file is malformed and will not be overwritten".to_string()
        } else if self.persisted {
            format!(
                "{} persisted installed app(s) in {}",
                self.state.installed.len(),
                self.home.display()
            )
        } else {
            format!(
                "no persisted state yet in {}; preview seed apps are not counted as installed",
                self.home.display()
            )
        };
        let mode_note = match self.batch_mode {
            BatchMode::Install => {
                "signed manifest, public key and one artifact per app to install are required"
            }
            BatchMode::Uninstall => {
                "exact requested apps only; installed dependents block, orphans are kept and named; signed manifest is optional for relations"
            }
        };
        format!(
            "{state}; {}; {mode_note}; execution is synchronous: plan, confirm, then per-item outcomes (no live progress is invented)",
            self.pending_journal_label()
        )
    }

    fn batch_execute_label(&self) -> &'static str {
        let armed = self.batch_pending.as_ref() == Some(&self.batch_pending_snapshot());
        match (self.batch_mode, armed) {
            (BatchMode::Install, false) => self.t("batch_execute_install"),
            (BatchMode::Install, true) => self.t("batch_confirm_install"),
            (BatchMode::Uninstall, false) => self.t("batch_execute_uninstall"),
            (BatchMode::Uninstall, true) => self.t("batch_confirm_uninstall"),
        }
    }

    fn batch_pending_snapshot(&self) -> BatchPending {
        BatchPending {
            mode: self.batch_mode,
            apps: self.batch_apps.clone(),
            manifest: self.batch_manifest.clone(),
            pubkey: self.batch_pubkey.clone(),
            artifacts: self.batch_artifacts.clone(),
        }
    }

    fn open_batch_dialog(&mut self) {
        self.channel_dialog = false;
        self.rollback_consent = None;
        self.batch_dialog = true;
        self.batch_pending = None;
        if self.batch_note.is_empty() {
            self.batch_note =
                "Plan is a dry run. Execute asks for a second confirming press bound to these exact inputs."
                    .into();
        }
        self.status = format!(
            "{}: {}. Esc closes.",
            self.t("batch_title"),
            self.batch_summary()
        );
    }

    fn close_batch_dialog(&mut self) {
        if self.batch_pending.take().is_some() {
            self.status = "Batch cancelled; nothing was installed or removed.".into();
        }
        self.batch_dialog = false;
    }

    fn set_batch_mode(&mut self, mode: BatchMode) {
        if self.batch_mode != mode {
            self.batch_mode = mode;
            self.batch_pending = None;
            self.batch_note =
                "Mode changed; any earlier plan/confirmation was discarded. Plan again.".into();
            self.status = self.batch_note.clone();
        }
    }

    fn batch_field_value(&self, id: &str) -> &str {
        match id {
            "batch-apps" => &self.batch_apps,
            "batch-manifest" => &self.batch_manifest,
            "batch-pubkey" => &self.batch_pubkey,
            _ => &self.batch_artifacts,
        }
    }

    fn set_batch_field(&mut self, id: &str, value: String) {
        let value: String = value
            .chars()
            .filter(|c| !c.is_control() && !is_format_char(*c))
            .take(1024)
            .collect();
        match id {
            "batch-apps" => self.batch_apps = value,
            "batch-manifest" => self.batch_manifest = value,
            "batch-pubkey" => self.batch_pubkey = value,
            "batch-artifacts" => self.batch_artifacts = value,
            _ => return,
        }
        // Confirmation is bound to exact inputs.
        self.batch_pending = None;
    }

    fn batch_set_note(&mut self, note: String) {
        self.status = note.clone();
        self.batch_note = note;
    }

    fn parse_batch_apps(&self) -> Result<Vec<String>, String> {
        let mut apps = Vec::new();
        for raw in self.batch_apps.split([',', ';']) {
            let app = raw.trim();
            if app.is_empty() {
                continue;
            }
            if !valid_app_id(app) {
                return Err(format!("bad app ID {app:?}"));
            }
            if apps.iter().any(|a: &String| a == app) {
                return Err(format!("duplicate app ID {app}"));
            }
            apps.push(app.to_string());
        }
        if apps.is_empty() {
            return Err("enter at least one app ID".into());
        }
        Ok(apps)
    }

    fn parse_batch_artifacts(&self) -> Result<Vec<(String, PathBuf)>, String> {
        let mut artifacts = Vec::new();
        for raw in self.batch_artifacts.split(';') {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            let (app, path) = item
                .split_once('=')
                .ok_or_else(|| format!("bad artifact {item:?} (want app=path)"))?;
            let app = app.trim();
            let path = path.trim();
            if !valid_app_id(app) || path.is_empty() {
                return Err(format!("bad artifact {item:?} (want app=path)"));
            }
            if artifacts.iter().any(|(a, _): &(String, PathBuf)| a == app) {
                return Err(format!("duplicate artifact for {app}"));
            }
            artifacts.push((app.to_string(), PathBuf::from(path)));
        }
        Ok(artifacts)
    }

    /// Load the signed manifest when the mode/fields require or
    /// offer one. Install requires it; uninstall accepts an
    /// optional manifest+key pair so signed relations apply.
    fn batch_manifest(&self) -> Result<Option<Manifest>, String> {
        let manifest_path = self.batch_manifest.trim();
        let pubkey_hex = self.batch_pubkey.trim();
        match self.batch_mode {
            BatchMode::Install if manifest_path.is_empty() || pubkey_hex.is_empty() => {
                return Err("batch install needs a signed manifest file and its public key".into());
            }
            BatchMode::Uninstall if manifest_path.is_empty() && pubkey_hex.is_empty() => {
                return Ok(None);
            }
            BatchMode::Uninstall if manifest_path.is_empty() || pubkey_hex.is_empty() => {
                return Err(
                    "for signed uninstall relations give both manifest file and public key, or neither"
                        .into(),
                );
            }
            _ => {}
        }
        let key = parse_pubkey_hex(pubkey_hex).map_err(|e| e.to_string())?;
        if let Some(pinned) = STORE_PUBLIC_KEY {
            if pinned != key {
                return Err(
                    "given public key disagrees with the pinned store key; refusing".into(),
                );
            }
        }
        let manifest = load_signed_manifest_file(std::path::Path::new(manifest_path), &key)
            .map_err(|e| e.to_string())?;
        let freshness = cli_manifest_freshness(&manifest)?;
        if !self.channel.accepts(&Channel::parse(&manifest.channel)) {
            return Err(format!(
                "manifest is for the {} channel; current {} channel does not accept it",
                manifest.channel,
                self.channel.name()
            ));
        }
        let _ = freshness;
        Ok(Some(manifest))
    }

    /// Installed set from disk only. Preview seed state is never
    /// presented as installed. `None` means no state file yet.
    fn batch_installed_from_disk(&self) -> Result<Option<Vec<(String, Version)>>, String> {
        if self.state_blocked {
            return Err("persisted state file is malformed and will not be overwritten".into());
        }
        match load_state(&self.home)? {
            Some(state) => Ok(Some(state.installed.into_iter().collect())),
            None => Ok(None),
        }
    }

    /// Dry-run plan. Returns (note, can_proceed). Writes nothing.
    fn batch_plan(&self) -> (String, bool) {
        if self.batch_demo_active() {
            return (
                "Batch preview only: plan shown in the fixture note; execution and recovery refuse and nothing persists."
                    .into(),
                false,
            );
        }
        let pending = self.pending_journals();
        if !pending.is_empty() {
            return (
                format!(
                    "Batch refused: pending journal(s) ({}); recover journals first, nothing was changed",
                    pending.join(", ")
                ),
                false,
            );
        }
        let requested = match self.parse_batch_apps() {
            Ok(v) => v,
            Err(e) => return (format!("Batch plan refused: {e}"), false),
        };
        let installed_disk = match self.batch_installed_from_disk() {
            Ok(v) => v,
            Err(e) => return (format!("Batch plan refused: {e}"), false),
        };
        match self.batch_mode {
            BatchMode::Install => {
                let manifest = match self.batch_manifest() {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        return (
                            "Batch plan refused: signed manifest is required".into(),
                            false,
                        )
                    }
                    Err(e) => return (format!("Batch plan refused: {e}"), false),
                };
                let artifacts = match self.parse_batch_artifacts() {
                    Ok(v) => v,
                    Err(e) => return (format!("Batch plan refused: {e}"), false),
                };
                let installed = installed_disk.unwrap_or_default();
                let full = resolve_install_full(
                    &requested,
                    &relations_from_manifest(&manifest),
                    &ranged_relations_from_manifest(&manifest),
                    &manifest.entries,
                    &installed,
                    &OptionalPolicy::new(),
                );
                let mut lines = format_resolution_plan(&full.plan, None);
                lines.extend(format_skipped(&full.skipped));
                let needed: Vec<&str> = full
                    .plan
                    .ordered
                    .iter()
                    .filter(|a| a.action != ResolveAction::AlreadySatisfied)
                    .map(|a| a.app_id.as_str())
                    .collect();
                let mut artifact_ok = true;
                for app in &needed {
                    if !artifacts.iter().any(|(a, _)| a == app) {
                        lines.push(format!(
                            "blocked: missing artifact for {app} (want {app}=path)"
                        ));
                        artifact_ok = false;
                    }
                }
                for (app, _) in &artifacts {
                    if !needed.contains(&app.as_str()) {
                        lines.push(format!(
                            "blocked: artifact for {app} is not needed by this plan"
                        ));
                        artifact_ok = false;
                    }
                }
                let can = full.can_proceed() && artifact_ok;
                if !can {
                    lines.push("batch plan blocked: nothing was installed or removed".into());
                }
                (lines.join("; "), can)
            }
            BatchMode::Uninstall => {
                let Some(installed) = installed_disk else {
                    return (
                        "Batch plan refused: no persisted store state; nothing is installed (preview seed is not counted)"
                            .into(),
                        false,
                    );
                };
                let manifest = match self.batch_manifest() {
                    Ok(m) => m,
                    Err(e) => return (format!("Batch plan refused: {e}"), false),
                };
                let (relations, ranged, relation_note) = match &manifest {
                    Some(m) => (
                        relations_from_manifest(m),
                        ranged_relations_from_manifest(m),
                        "signed relations applied",
                    ),
                    None => (
                        Vec::new(),
                        Vec::new(),
                        "no signed manifest given: signed relations unknown, exact requested apps only",
                    ),
                };
                let plan = plan_uninstall(
                    &requested,
                    &installed,
                    &relations,
                    &ranged,
                    &UninstallPolicy::default(),
                );
                let can = plan.can_proceed();
                let mut note = format!(
                    "{}; {relation_note}",
                    plan.report_text().replace('\n', "; ")
                );
                if !can {
                    note.push_str("; batch plan blocked: nothing was removed");
                }
                (note, can)
            }
        }
    }

    fn plan_batch_gui(&mut self) {
        self.batch_pending = None;
        let (note, _) = self.batch_plan();
        self.batch_set_note(note);
    }

    fn resync_after_batch(&mut self) -> Option<String> {
        self.library_audit = None;
        self.reclaim_armed = false;
        match load_state(&self.home) {
            Ok(Some(state)) => {
                self.channel = state.channel.clone();
                self.state = state;
                self.persisted = true;
                self.state_blocked = false;
                let mut store = Store::new();
                for (id, version) in &self.state.installed {
                    store.set_installed(id, version.clone());
                }
                self.store = store;
                None
            }
            Ok(None) => {
                // A real batch/recovery ran but no state file
                // remains: show the real empty state, never the
                // preview seed.
                self.state = StoreState::default();
                self.persisted = true;
                self.state_blocked = false;
                self.store = Store::new();
                None
            }
            Err(e) => {
                self.state_blocked = true;
                Some(format!(
                    "GUI state reload failed ({e}); disk result above stands, restart after resolving the state file"
                ))
            }
        }
    }

    fn execute_batch_gui(&mut self) {
        if self.batch_demo_active() {
            self.batch_pending = None;
            self.batch_set_note(
                "Batch preview only: nothing was installed, removed, or persisted.".into(),
            );
            return;
        }
        let snapshot = self.batch_pending_snapshot();
        if self.batch_pending.as_ref() != Some(&snapshot) {
            // First press: re-plan from current inputs and arm
            // confirmation only for a proceedable plan.
            let (note, can) = self.batch_plan();
            if can {
                self.batch_pending = Some(snapshot);
                self.batch_set_note(format!(
                    "{note}; press Confirm to execute exactly this batch (editing any field cancels confirmation)"
                ));
            } else {
                self.batch_pending = None;
                self.batch_set_note(note);
            }
            return;
        }
        // Confirming press: re-validate, never trust stale text.
        let (note, can) = self.batch_plan();
        if !can {
            self.batch_pending = None;
            self.batch_set_note(note);
            return;
        }
        self.batch_pending = None;
        let requested = match self.parse_batch_apps() {
            Ok(v) => v,
            Err(e) => {
                self.batch_set_note(format!("Batch refused: {e}"));
                return;
            }
        };
        let result: Result<String, String> = match self.batch_mode {
            BatchMode::Install => (|| {
                let manifest = self
                    .batch_manifest()?
                    .ok_or_else(|| "signed manifest is required".to_string())?;
                let artifacts = self.parse_batch_artifacts()?;
                let report = execute_install_batch(
                    &self.home,
                    &requested,
                    &manifest,
                    &relations_from_manifest(&manifest),
                    &ranged_relations_from_manifest(&manifest),
                    &OptionalPolicy::new(),
                    &artifacts,
                    now_unix(),
                )?;
                Ok(report.report_text().replace('\n', "; "))
            })(),
            BatchMode::Uninstall => (|| {
                let manifest = self.batch_manifest()?;
                let (relations, ranged) = match &manifest {
                    Some(m) => (
                        relations_from_manifest(m),
                        ranged_relations_from_manifest(m),
                    ),
                    None => (Vec::new(), Vec::new()),
                };
                let report = execute_uninstall_batch(
                    &self.home,
                    &requested,
                    &relations,
                    &ranged,
                    &UninstallPolicy::default(),
                    now_unix(),
                )?;
                Ok(report.report_text().replace('\n', "; "))
            })(),
        };
        match result {
            Ok(report) => {
                let reload = self.resync_after_batch();
                let mut note = format!("Batch complete: {report}");
                if let Some(extra) = reload {
                    note.push_str("; ");
                    note.push_str(&extra);
                }
                self.batch_set_note(note);
            }
            Err(e) => {
                // Executor refusals keep journals where the
                // engine says so; surface that honestly and
                // resync whatever disk state now holds.
                let reload = self.resync_after_batch();
                let mut note = format!(
                    "Batch failed/refused: {e}; {}",
                    self.pending_journal_label()
                );
                if let Some(extra) = reload {
                    note.push_str("; ");
                    note.push_str(&extra);
                }
                self.batch_set_note(note);
            }
        }
    }

    fn recover_batch_gui(&mut self) {
        self.batch_pending = None;
        if self.batch_demo_active() {
            self.batch_set_note(
                "Batch preview only: journal recovery refused and nothing persists.".into(),
            );
            return;
        }
        let pending = self.pending_journals();
        let note = match pending.as_slice() {
            [] => "Journal recovery: no pending journals; nothing was changed.".to_string(),
            ["install"] => match recover_installs(&self.home, now_unix()) {
                Ok((report, _)) => format!("Journal recovery: {}", report.summary()),
                Err(e) => format!("Journal recovery failed: {e}; journal kept"),
            },
            ["install batch"] => match recover_install_batch(&self.home, now_unix()) {
                Ok(report) => format!(
                    "Journal recovery: {}",
                    report.report_text().replace('\n', "; ")
                ),
                Err(e) => format!("Journal recovery failed: {e}; journal kept"),
            },
            ["uninstall"] => match recover_uninstalls(&self.home, now_unix()) {
                Ok(report) => format!(
                    "Journal recovery: {}",
                    report.report_text().replace('\n', "; ")
                ),
                Err(e) => format!("Journal recovery failed: {e}; journal kept"),
            },
            many => format!(
                "Journal recovery refused: multiple pending journals ({}); none recovered, all kept for a human decision",
                many.join(", ")
            ),
        };
        let reload = if pending.len() == 1 {
            self.resync_after_batch()
        } else {
            None
        };
        let mut note = note;
        if let Some(extra) = reload {
            note.push_str("; ");
            note.push_str(&extra);
        }
        self.batch_set_note(note);
    }

    /// Explicit demo fixture (`--view batch`, screenshot QA):
    /// labeled in-memory plan; execution/recovery refuse.
    fn seed_batch_demo(&mut self) {
        self.persisted = false;
        self.state_blocked = false;
        self.batch_demo = true;
        self.view = View::Updates;
        self.batch_dialog = true;
        self.batch_mode = BatchMode::Install;
        self.batch_apps = "com.crabbyfiles.files, com.crabbyfiles.notes".into();
        self.batch_manifest = "signed-manifest.txt (preview fixture)".into();
        self.batch_pubkey = "test public key (preview fixture)".into();
        self.batch_artifacts =
            "com.crabbyfiles.files=files.bin; com.crabbyfiles.notes=notes.bin".into();
        self.batch_note = "Preview plan: resolve com.crabbyfiles.files Install v0.1.4; resolve com.crabbyfiles.notes Install v0.2.0; plan only: nothing was downloaded, installed or removed; execution refuses in preview".into();
        self.status =
            "Demo batch preview (in-memory only): execution and recovery refuse, nothing persists"
                .into();
    }

    /// Execute the offered rollback after both acknowledgements.
    /// Re-plans with consent at execution time (never trusting a
    /// stale offer) and installs the exact signed-manifest entry
    /// through the shared verified download path.
    fn execute_rollback(&mut self) {
        let (app_id, from, to, entry) = match self.rollback_offer() {
            Some(RollbackOffer::Eligible {
                app_id,
                from,
                to,
                entry,
                ..
            }) => (app_id, from, to, entry),
            Some(RollbackOffer::Refused(reason)) => {
                self.status = reason;
                return;
            }
            None => {
                self.status =
                    "Rollback: no known-good earlier version recorded in real install history."
                        .into();
                return;
            }
        };
        if self.rollback_demo || !self.persisted {
            self.rollback_consent = None;
            self.status =
                "Rollback preview only: nothing was downloaded, installed, or persisted.".into();
            return;
        }
        let (confirmed, data_ack) = self.rollback_consent_flags(&app_id, &from, &to);
        if !confirmed || !data_ack {
            self.status = match (confirmed, data_ack) {
                (false, false) => {
                    "Rollback needs both explicit confirmation and the data-risk acknowledgement."
                        .into()
                }
                (false, true) => "Rollback needs explicit confirmation.".into(),
                (true, false) => {
                    "Rollback needs the data-risk acknowledgement (back up app data first).".into()
                }
                (true, true) => unreachable!(),
            };
            return;
        }
        let Some(manifest) = self.remote_manifest.clone() else {
            self.status =
                "Rollback: no signature-verified manifest; refusing unsigned rollback.".into();
            return;
        };
        let plan = match plan_rollback(
            &app_id,
            &from,
            &to,
            &manifest,
            true,
            &self.channel,
            true,
            true,
        ) {
            Ok(plan) => plan,
            Err(refusal) => {
                self.rollback_consent = None;
                self.status = format!("Rollback refused: {}", refusal.label());
                return;
            }
        };
        // The entry being installed must be exactly the planner's
        // signed-manifest artifact for the target version.
        if entry.app_id != plan.app_id
            || entry.version != plan.to
            || entry.size_bytes != plan.size_bytes
            || entry.sha256_hex != plan.sha256_hex
            || entry.url != plan.url
        {
            self.rollback_consent = None;
            self.status =
                "Rollback refused: manifest entry no longer matches the rollback plan.".into();
            return;
        }
        self.rollback_consent = None;
        self.channel_dialog = false;
        if self.start_verified_download(entry, DownloadKind::Rollback { from: from.clone() }) {
            self.status = format!(
                "Rolling back {app_id} v{from} -> v{to}: downloading the signature-verified v{to} artifact (SHA-256 checked before install)"
            );
        }
    }

    /// Explicit demo fixture (`--view rollback`, for screenshot
    /// QA): in-memory known-good history plus a test-signed,
    /// verified manifest listing the older version, with both
    /// consent boxes checked so the enabled state is visible.
    /// `rollback_demo` makes execution refuse and nothing here
    /// is ever persisted.
    fn seed_rollback_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        self.state = state;
        self.persisted = false;
        self.state_blocked = false;
        self.rollback_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.4"));
        let artifact = b"crabbyfiles-0.1.3-demo-artifact";
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: v("0.1.3"),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(artifact)),
                url: "https://example.invalid/crabbyfiles-0.1.3-demo.zip".into(),
                release_notes: "Demo rollback entry from the test manifest".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).expect("demo manifest is valid");
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        signed
            .verify(&pubkey)
            .expect("demo manifest verifies against the test key");
        self.remote_manifest = Some(signed.manifest);
        self.view = View::Updates;
        self.channel_dialog = true;
        self.rollback_consent = Some(RollbackConsent {
            app_id: "com.crabbyfiles.files".into(),
            from: v("0.1.4"),
            to: v("0.1.3"),
            confirmed: true,
            data_ack: true,
        });
        self.status =
            "Demo rollback preview (test-signed manifest, in-memory only): execution is disabled in preview and persists nothing"
                .into();
    }

    /// Explicit demo fixture (`--view plan`, for screenshot QA):
    /// in-memory installed v0.1.3 plus a test-signed, verified
    /// manifest listing v0.1.4, opened on the detail page so the
    /// install plan — including the disk-space preflight probed
    /// against the real stage volume — is visible. `plan_demo`
    /// makes execution refuse and nothing here is persisted.
    fn seed_plan_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        self.persisted = false;
        self.state_blocked = false;
        self.plan_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.3"));
        let _ = self.store.apply(
            "com.crabbyfiles.files",
            StoreEvent::UpdateFound {
                available: v("0.1.4"),
            },
        );
        // Real bytes, so the signed size/hash are honest for the
        // demo artifact; it is never fetched (example.invalid).
        let artifact = vec![0u8; 8 * 1024 * 1024];
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: v("0.1.4"),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(&artifact)),
                url: "https://example.invalid/crabbyfiles-0.1.4-demo.zip".into(),
                release_notes: "Demo update entry from the test manifest".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).expect("demo manifest is valid");
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        signed
            .verify(&pubkey)
            .expect("demo manifest verifies against the test key");
        self.remote_manifest = Some(signed.manifest);
        self.selected = "com.crabbyfiles.files".to_string();
        self.view = View::Detail;
        self.status =
            "Demo install-plan preview (test-signed manifest, in-memory only): execution is disabled in preview and persists nothing"
                .into();
    }

    /// Explicit demo fixture (`--view policy`, for screenshot
    /// QA): in-memory pin + skip + hold policy and a test-signed,
    /// verified manifest offering newer versions, so the channel
    /// dialog shows each held-offer decision. `policy_demo`
    /// makes the policy buttons refuse; nothing persists.
    fn seed_policy_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.task-manager", v("0.1.2"), 100);
        state.set_pin("com.crabbyfiles.files", v("0.1.3"));
        state.skip_version("com.crabbyfiles.task-manager", v("0.1.3"));
        state.hold_updates(now_unix(), 7);
        self.state = state;
        self.persisted = false;
        self.state_blocked = false;
        self.policy_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.3"));
        self.store
            .set_installed("com.crabbyfiles.task-manager", v("0.1.2"));
        let entry = |app_id: &str, version: &str| {
            let artifact = format!("{app_id}-{version}-demo-artifact");
            ManifestEntry {
                app_id: app_id.into(),
                version: v(version),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(artifact.as_bytes())),
                url: format!("https://example.invalid/{app_id}-{version}-demo.zip"),
                release_notes: "Demo entry from the test manifest".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }
        };
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![
                entry("com.crabbyfiles.files", "0.1.4"),
                entry("com.crabbyfiles.task-manager", "0.1.3"),
            ],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).expect("demo manifest is valid");
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        signed
            .verify(&pubkey)
            .expect("demo manifest verifies against the test key");
        self.remote_manifest = Some(signed.manifest);
        self.selected = "com.crabbyfiles.files".to_string();
        self.view = View::Updates;
        self.channel_dialog = true;
        self.status =
            "Demo update-policy preview (test-signed manifest, in-memory only): policy changes are disabled in preview and persist nothing"
                .into();
    }

    /// Explicit demo fixture (`--view rollout`, for screenshot
    /// QA): a fixed in-memory device id and a test-signed
    /// manifest at a 65% staged-rollout wave. The selected app
    /// (Files, bucket 69) is deferred by the wave while Task
    /// Manager (bucket 61) is offered, so the channel dialog
    /// shows both decisions. `rollout_demo` makes the policy
    /// buttons refuse; nothing persists and the demo device id
    /// is never written to a state file.
    fn seed_rollout_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.task-manager", v("0.1.2"), 100);
        state.device_id = Some("demo-device-0001".into());
        self.state = state;
        self.persisted = false;
        self.state_blocked = false;
        self.rollout_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.3"));
        self.store
            .set_installed("com.crabbyfiles.task-manager", v("0.1.2"));
        let entry = |app_id: &str, version: &str| {
            let artifact = format!("{app_id}-{version}-demo-artifact");
            ManifestEntry {
                app_id: app_id.into(),
                version: v(version),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(artifact.as_bytes())),
                url: format!("https://example.invalid/{app_id}-{version}-demo.zip"),
                release_notes: "Demo entry from the test manifest".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }
        };
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: vec![
                entry("com.crabbyfiles.files", "0.1.4"),
                entry("com.crabbyfiles.task-manager", "0.1.3"),
            ],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).expect("demo manifest is valid");
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        signed
            .verify(&pubkey)
            .expect("demo manifest verifies against the test key");
        self.remote_manifest = Some(signed.manifest);
        self.selected = "com.crabbyfiles.files".to_string();
        self.view = View::Updates;
        self.channel_dialog = true;
        self.status =
            "Demo staged-rollout preview (test-signed manifest, in-memory only): policy changes are disabled in preview and persist nothing"
                .into();
    }

    /// Explicit demo fixture (`--view security`, for screenshot
    /// QA): Files v0.1.2 is pinned, all updates are held, and
    /// this device (bucket 69) is outside the 65% wave, yet the
    /// test-signed manifest's v0.1.3 security floor for Files
    /// makes its v0.1.4 update a required security update.
    /// Task Manager has no floor, so the hold still defers it.
    /// `security_demo` makes policy buttons refuse; nothing
    /// persists.
    fn seed_security_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.2"), 100);
        state.record_install("com.crabbyfiles.task-manager", v("0.1.2"), 100);
        state.set_pin("com.crabbyfiles.files", v("0.1.2"));
        state.hold_updates(now_unix(), 7);
        state.device_id = Some("demo-device-0001".into());
        self.state = state;
        self.persisted = false;
        self.state_blocked = false;
        self.security_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.2"));
        self.store
            .set_installed("com.crabbyfiles.task-manager", v("0.1.2"));
        let entry = |app_id: &str, version: &str, floor: Option<&str>| {
            let artifact = format!("{app_id}-{version}-demo-artifact");
            ManifestEntry {
                app_id: app_id.into(),
                version: v(version),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(artifact.as_bytes())),
                url: format!("https://example.invalid/{app_id}-{version}-demo.zip"),
                release_notes: "Demo entry from the test manifest".into(),
                deltas: Vec::new(),
                security_floor: floor.map(v),
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }
        };
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: vec![
                entry("com.crabbyfiles.files", "0.1.4", Some("0.1.3")),
                entry("com.crabbyfiles.task-manager", "0.1.3", None),
            ],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).expect("demo manifest is valid");
        let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
        signed
            .verify(&pubkey)
            .expect("demo manifest verifies against the test key");
        self.remote_manifest = Some(signed.manifest);
        self.selected = "com.crabbyfiles.files".to_string();
        self.view = View::Updates;
        self.channel_dialog = true;
        self.status =
            "Demo security-floor preview (test-signed manifest, in-memory only): policy changes are disabled in preview and persist nothing"
                .into();
    }

    /// Re-hash every installed/staged artifact and classify it
    /// against the persisted state (and the verified remote
    /// manifest, when one has been fetched). Read-only.
    fn verify_library(&mut self) {
        if self.audit_demo {
            self.status =
                "Demo audit preview (in-memory only): nothing was read from or written to disk"
                    .into();
            return;
        }
        if self.state_blocked {
            self.status =
                "Store state file is malformed; refusing to classify artifacts against it".into();
            return;
        }
        self.reclaim_armed = false;
        let audit = audit_library(&self.home, &self.state, self.remote_manifest.as_ref());
        self.status = format!(
            "Library audit: {}{}",
            audit.summary(),
            if self.remote_manifest.is_none() {
                " (no signed manifest fetched: marker self-consistency only)"
            } else {
                ""
            }
        );
        self.library_audit = Some(audit);
    }

    /// Two-step reclaim of superseded/orphan/redundant/unusable
    /// artifacts. Never touches the current install or unknown
    /// files (see `crabby_store::library`).
    fn reclaim_library_gui(&mut self) {
        if self.audit_demo {
            self.status =
                "Demo audit preview: reclaim is disabled in preview and nothing was deleted".into();
            return;
        }
        if self.state_blocked {
            self.status = "Store state file is malformed; refusing to reclaim against it".into();
            return;
        }
        if self.library_audit.is_none() {
            self.verify_library();
        }
        let reclaimable = self
            .library_audit
            .as_ref()
            .map(|a| (a.reclaimable_count(), a.reclaimable_bytes))
            .unwrap_or((0, 0));
        if reclaimable.0 == 0 {
            self.reclaim_armed = false;
            self.status =
                "Nothing reclaimable: no superseded, orphan, redundant, or unusable artifacts"
                    .into();
            return;
        }
        if !self.reclaim_armed {
            self.reclaim_armed = true;
            self.status = format!(
                "Reclaim {} from {} superseded/orphan/redundant artifact(s)? Current installs and unknown files are kept. Click Confirm reclaim to proceed.",
                format_bytes(reclaimable.1),
                reclaimable.0
            );
            return;
        }
        self.reclaim_armed = false;
        let report = reclaim_library(&self.home, &self.state, self.remote_manifest.as_ref());
        self.library_audit = Some(audit_library(
            &self.home,
            &self.state,
            self.remote_manifest.as_ref(),
        ));
        self.status = format!("Library reclaim: {}", report.summary());
    }

    fn bundle_path(&self) -> PathBuf {
        self.home.join("store-state-bundle.txt")
    }

    /// Portability export (Library panel): write the state
    /// bundle next to the store home, never overwriting an
    /// earlier bundle. Device id is not exported (portability.rs).
    fn export_state_gui(&mut self) {
        if self.state_blocked {
            self.status = "Store state file is malformed; refusing to export it".into();
            return;
        }
        let mut out = self.bundle_path();
        let mut n = 1;
        while out.exists() {
            out = self.home.join(format!("store-state-bundle-{n}.txt"));
            n += 1;
        }
        let result = std::fs::create_dir_all(&self.home)
            .map_err(|e| e.to_string())
            .and_then(|()| {
                std::fs::write(&out, export_state(&self.state, now_unix()))
                    .map_err(|e| e.to_string())
            });
        match result {
            Ok(()) => {
                let note = format!(
                    "Exported store state to {} ({} installed, channel {}; device id not exported)",
                    out.display(),
                    self.state.installed.len(),
                    self.channel.name()
                );
                self.portability_note = Some(note.clone());
                self.status = note;
            }
            Err(e) => self.status = format!("State export failed: {e}"),
        }
    }

    /// Portability import preview: read the bundle at the
    /// well-known path and preview the merge-newer import.
    /// Nothing persists until Apply import is pressed.
    fn preview_import_gui(&mut self) {
        let path = self.bundle_path();
        let result = std::fs::read_to_string(&path)
            .map_err(|e| {
                format!(
                    "reading {}: {e} (place a bundle there, or Export state first)",
                    path.display()
                )
            })
            .and_then(|text| parse_bundle(&text));
        match result {
            Ok(bundle) => {
                let preview = preview_import(&self.state, &bundle, ImportPolicy::MergeNewer);
                self.import_armed = !preview.is_noop();
                let note = format!(
                    "Import preview (merge-newer): {}{}",
                    preview.summary(),
                    if self.import_armed {
                        " - press Apply import to persist"
                    } else {
                        " - nothing to change"
                    }
                );
                self.portability_note = Some(note.clone());
                self.status = note;
            }
            Err(e) => {
                self.import_armed = false;
                self.status = format!("Import preview failed: {e}");
            }
        }
    }

    /// Apply the previewed import: re-reads and re-previews
    /// fresh, then persists through save_state. Refuses when
    /// no preview is armed or the state file is malformed.
    fn apply_import_gui(&mut self) {
        if !self.import_armed {
            self.status = "Preview an import first; nothing was applied".into();
            return;
        }
        if self.state_blocked {
            self.status = "Store state file is malformed; refusing to overwrite it".into();
            return;
        }
        self.import_armed = false;
        let path = self.bundle_path();
        let result = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))
            .and_then(|text| parse_bundle(&text))
            .and_then(|bundle| {
                let merged = apply_import(&self.state, &bundle, ImportPolicy::MergeNewer);
                save_state(&self.home, &merged).map(|_| merged)
            });
        match result {
            Ok(merged) => {
                self.channel = merged.channel.clone();
                self.state = merged;
                self.persisted = true;
                let note = format!(
                    "Import applied and saved ({} installed, channel {})",
                    self.state.installed.len(),
                    self.channel.name()
                );
                self.portability_note = Some(note.clone());
                self.status = note;
            }
            Err(e) => self.status = format!("Import apply failed: {e}"),
        }
    }

    /// Explicit demo fixture (`--view audit`, for screenshot QA):
    /// in-memory audit findings covering current-verified,
    /// superseded-reclaimable, unusable-stage, and missing-current.
    /// `audit_demo` makes reclaim refuse and nothing is deleted.
    fn seed_audit_demo(&mut self) {
        let v = |s: &str| Version::parse(s).unwrap();
        self.persisted = false;
        self.state_blocked = false;
        self.audit_demo = true;
        self.store
            .set_installed("com.crabbyfiles.files", v("0.1.4"));
        let finding =
            |location, app_id: &str, version: &str, size, role, integrity, reclaimable| {
                LibraryFinding {
                    location,
                    app_id: app_id.into(),
                    version: Some(v(version)),
                    entry_name: version.into(),
                    path: self.home.join("install").join(app_id).join(version),
                    size_bytes: size,
                    role,
                    integrity,
                    reclaimable,
                    unknown_files: Vec::new(),
                }
            };
        let findings = vec![
            finding(
                ArtifactLocation::Installed,
                "com.crabbyfiles.files",
                "0.1.4",
                8 * 1024 * 1024,
                ArtifactRole::Current,
                Integrity::VerifiedManifest,
                false,
            ),
            finding(
                ArtifactLocation::Installed,
                "com.crabbyfiles.files",
                "0.1.3",
                7 * 1024 * 1024,
                ArtifactRole::Superseded,
                Integrity::SelfConsistent,
                true,
            ),
            finding(
                ArtifactLocation::Staged,
                "com.crabbyfiles.files",
                "0.1.5",
                1024 * 1024,
                ArtifactRole::StagedUnusable,
                Integrity::Corrupt("marker says 8.0 MiB, bytes are 1.0 MiB".into()),
                true,
            ),
            finding(
                ArtifactLocation::Installed,
                "com.crabbyfiles.mail",
                "2.0.0",
                0,
                ArtifactRole::MissingCurrent,
                Integrity::MissingArtifact,
                false,
            ),
        ];
        let total_bytes = findings.iter().map(|f| f.size_bytes).sum();
        let reclaimable_bytes = findings
            .iter()
            .filter(|f| f.reclaimable)
            .map(|f| f.size_bytes)
            .sum();
        self.library_audit = Some(LibraryAudit {
            findings,
            total_bytes,
            reclaimable_bytes,
        });
        self.view = View::Library;
        self.status =
            "Demo library-audit preview (in-memory only): reclaim is disabled in preview and nothing is deleted"
                .into();
    }

    fn uninstall(&mut self, app_id: &str) {
        // Leap-22: with a verified manifest, never strand an
        // installed dependent that requires this app. The
        // refusal names the dependents; removing the set is
        // the batch surface (agent/CLI plan), not a silent
        // cascade from one button.
        if let Some(manifest) = &self.remote_manifest {
            let installed: Vec<(String, Version)> = self
                .state
                .installed
                .iter()
                .map(|(id, v)| (id.clone(), v.clone()))
                .collect();
            let plan = plan_uninstall(
                &[app_id.to_string()],
                &installed,
                &relations_from_manifest(manifest),
                &ranged_relations_from_manifest(manifest),
                &UninstallPolicy::default(),
            );
            let blockers: Vec<&String> = plan
                .blockers
                .iter()
                .filter(|b| b.contains("requires"))
                .collect();
            if !blockers.is_empty() {
                self.status = format!(
                    "Uninstall refused: {}",
                    blockers
                        .iter()
                        .map(|b| b.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                return;
            }
        }
        self.library_audit = None;
        self.reclaim_armed = false;
        let version = self.store.state(app_id).installed_version().cloned();
        if self
            .store
            .apply(app_id, StoreEvent::RequestUninstall)
            .is_ok()
        {
            let _ = self.store.apply(app_id, StoreEvent::UninstallFinished);
            let name = self
                .catalog
                .get(app_id)
                .map(|e| e.name.clone())
                .unwrap_or_else(|| app_id.to_string());
            // Real artifact on disk? Remove exactly that version
            // directory and drop the persisted record. Preview
            // state has no artifact and stays labeled as such.
            let removed = version
                .as_ref()
                .map(|v| uninstall_artifact(&self.home.join("install"), app_id, v));
            match removed {
                Some(Ok(true)) => {
                    self.state.record_uninstall_at(app_id, now_unix());
                    self.persist();
                    self.status = format!("Uninstalled {name} (verified artifact removed)");
                }
                Some(Ok(false)) | None => {
                    if self.state.installed.contains_key(app_id) {
                        self.state.record_uninstall_at(app_id, now_unix());
                        self.persist();
                        self.status =
                            format!("Uninstalled {name} (record removed; no artifact was on disk)");
                    } else {
                        self.status = format!("Uninstalled {name} (preview state only)");
                    }
                }
                Some(Err(e)) => {
                    // The artifact/record are still there; restore
                    // the installed state instead of claiming the
                    // app is gone.
                    if let Some(v) = &version {
                        self.store.set_installed(app_id, v.clone());
                    }
                    self.status = format!("Uninstall of {name} refused: {e}");
                }
            }
        }
    }

    /// Fetch the configured remote manifest on a worker thread.
    /// With no config this is an honest no-op status, never a
    /// pretend check.
    /// Channel dialog lines: switch assessment, offer policy
    /// evaluation and rollback offer/refusal, all engine-computed.
    /// Honest state: with no verified remote manifest, offers
    /// and rollback cannot be promised.
    fn channel_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("Current channel: {}", self.channel.name())];
        let installed = self.store.installed();
        if let Some((id, version)) = installed.first() {
            for target in [Channel::Stable, Channel::Beta, Channel::Nightly] {
                if target == self.channel {
                    continue;
                }
                let verdict = assess_channel_switch(&self.channel, &target, version, None);
                lines.push(format!(
                    "Switch to {}: {}",
                    target.name(),
                    match verdict {
                        ChannelSwitch::NoChange => "no change".to_string(),
                        ChannelSwitch::MoreFrequent =>
                            "more frequent builds; offers may appear".to_string(),
                        ChannelSwitch::Seamless => "seamless".to_string(),
                        ChannelSwitch::WaitForCatchUp { .. } =>
                            "wait for the channel to catch up (never downgrade)".to_string(),
                        ChannelSwitch::UnknownTarget =>
                            "target latest unknown until a verified manifest is fetched"
                                .to_string(),
                    }
                ));
            }
            lines.push(format!(
                "Assessed against {id} v{version} (first installed)."
            ));
        }
        // Persisted pin/skip/hold policy, shown whether or not a
        // manifest has been fetched yet.
        let now = now_unix();
        if self.state.pinned.is_empty()
            && self.state.skipped.is_empty()
            && !self.state.hold_active(now)
        {
            lines.push("Update policy: no pin, skip, or hold set.".into());
        }
        for (id, pin) in &self.state.pinned {
            lines.push(format!(
                "Policy: {id} pinned at v{pin} (later offers held)."
            ));
        }
        for (id, skipped) in &self.state.skipped {
            lines.push(format!("Policy: {id} v{skipped} skipped."));
        }
        if self.state.hold_active(now) {
            let until = self.state.hold_until_unix.unwrap_or(now);
            let days = ((until - now) + 86_399) / 86_400;
            lines.push(format!(
                "Policy: all updates held ({days} day{} remaining).",
                if days == 1 { "" } else { "s" }
            ));
        }
        if self.policy_demo || self.rollout_demo || self.security_demo {
            lines.push(
                "Preview/demo: policy changes are disabled here; nothing will be persisted.".into(),
            );
        }
        match &self.remote_manifest {
            Some(manifest) => {
                let installed_vec: Vec<(String, Version)> = installed
                    .iter()
                    .map(|(id, v)| ((*id).clone(), (*v).clone()))
                    .collect();
                let offers = check_updates(&installed_vec, manifest);
                // Staged rollout, stated plainly: the wave comes
                // from the signed manifest, the bucket is computed
                // on-device from the local device id (never sent).
                let wave = manifest.effective_rollout_percent();
                if wave >= 100 {
                    lines.push(
                        "Staged rollout: none (verified manifest offers to all devices).".into(),
                    );
                } else if let Some(device_id) = &self.state.device_id {
                    lines.push(format!(
                        "Staged rollout: wave {wave}% of devices; this device bucket {} for {} (id stays on-device).",
                        rollout_bucket(&self.selected, device_id),
                        self.selected
                    ));
                } else {
                    lines.push(format!(
                        "Staged rollout: wave {wave}% of devices; this device's bucket is assigned on the next update check."
                    ));
                }
                let mut policy = self.state.update_policy_for_manifest(manifest);
                if wave < 100 && self.state.device_id.is_none() {
                    // No bucket yet: show pin/skip/hold decisions
                    // only, rather than guessing offer/deferred
                    // from an empty id. The wave line above says
                    // the bucket is still pending.
                    policy.rollout_percent = 100;
                }
                policy.channel = self.channel.clone();
                let evaluated =
                    evaluate_offers(&offers, &Channel::parse(&manifest.channel), &policy, now);
                if evaluated.is_empty() {
                    lines.push("Policy: no offers in the verified manifest.".into());
                }
                for (offer, decision) in evaluated.iter().take(4) {
                    lines.push(format!(
                        "{} v{}: {}",
                        offer.app_id,
                        offer.available,
                        decision.label()
                    ));
                }
            }
            None => lines
                .push("No verified remote manifest yet: offer policy cannot be evaluated.".into()),
        }
        // Rollback: offered only when the planner says it is
        // eligible modulo explicit confirmation + data-risk
        // acknowledgement, both collected by the checkboxes
        // below; otherwise the honest refusal is shown and no
        // rollback controls appear.
        match self.rollback_offer() {
            Some(RollbackOffer::Eligible {
                app_id,
                from,
                to,
                warnings,
                ..
            }) => {
                lines.push(format!(
                    "Rollback available: {app_id} v{from} -> v{to} (signature-verified manifest lists v{to})."
                ));
                for warning in warnings {
                    lines.push(format!("Rollback warning: {warning}"));
                }
                if self.rollback_demo {
                    lines.push(
                        "Preview/demo: rollback execution is disabled here; nothing will be downloaded or persisted."
                            .into(),
                    );
                }
            }
            Some(RollbackOffer::Refused(reason)) => lines.push(reason),
            None => lines.push(
                "Rollback: no known-good earlier version recorded in real install history.".into(),
            ),
        }
        lines.push("Pin/Skip act on the selected app; Hold pauses all offers for 7 days.".into());
        lines
    }

    fn start_check(&mut self) {
        let Some(config) = self.remote_config.clone() else {
            self.status =
                "No remote store configured yet (no server or pinned signing key); see docs/UPDATES.md"
                    .into();
            return;
        };
        if self.checking {
            return;
        }
        if !self.real_downloading.is_empty() {
            self.status =
                "A download is in progress; wait for it to finish before checking.".into();
            return;
        }
        self.checking = true;
        self.status = format!("Checking {} ...", config.manifest_url);
        let installed: Vec<(String, Version)> = self
            .store
            .installed()
            .into_iter()
            .map(|(id, v)| (id.clone(), v.clone()))
            .collect();
        let (tx, rx) = mpsc::channel();
        self.remote_rx = Some(rx);
        let home = self.home.clone();
        let channel = self.channel.clone();
        let last_seen = self.state.last_seen_manifest_epoch;
        std::thread::spawn(move || {
            let client = crabby_core::net::HttpClient::default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            // Same gated path as the CLI: signature, channel,
            // freshness and anti-rollback (cache + persisted
            // clock) all pass before any offer is shown.
            let result = check_remote_updates_gated(
                &client,
                &config,
                &installed,
                &home.join("cache"),
                &channel,
                last_seen,
                now,
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(RemoteMsg::Checked(result));
        });
    }

    /// Close out the install journal after a failed/cancelled
    /// verified download (Leap-17): abort when nothing
    /// recoverable landed; if verified bytes did land, run
    /// recovery so the install is recorded, and sync the GUI
    /// state with the recovered record. Returns a status
    /// suffix (empty when the journal simply cleared).
    fn abort_or_recover(&mut self, app_id: &str, target: Option<&Version>) -> String {
        let Some(target) = target else {
            return " Install journal kept (target version unknown); recovery will reconcile on next launch."
                .into();
        };
        match abort_install(&self.home, app_id, target) {
            Ok(_) => String::new(),
            Err(abort_err) => match recover_installs(&self.home, now_unix()) {
                Ok((report, Some(state))) => {
                    if let Some(installed) = state.installed.get(app_id).cloned() {
                        self.store.set_installed(app_id, installed);
                    }
                    self.state = state;
                    self.persisted = true;
                    format!(" {}", report.summary())
                }
                Ok((report, None)) => format!(" {}", report.summary()),
                Err(e) => format!(" Install journal kept ({abort_err}); recovery failed: {e}"),
            },
        }
    }

    fn poll_remote(&mut self) {
        // Drain first: handling a message mutates self (persist).
        let msgs: Vec<RemoteMsg> = match &self.remote_rx {
            Some(rx) => rx.try_iter().collect(),
            None => return,
        };
        for msg in msgs {
            match msg {
                RemoteMsg::Checked(Ok((manifest, offers, freshness))) => {
                    self.checking = false;
                    // Pin/skip/hold policy gates which verified
                    // offers become installable UpdateAvailable
                    // states; held offers stay visible in the
                    // channel dialog with their decision label.
                    let (offers, held) =
                        self.policy_filtered_offers(&manifest, &offers, now_unix());
                    let known: Vec<String> =
                        self.catalog.apps.iter().map(|a| a.id.clone()).collect();
                    apply_update_offers(&mut self.store, &offers, &known);
                    // Remote catalog: verified manifest versions,
                    // sizes and notes replace the local preview
                    // values; unknown apps appear honestly labeled.
                    self.catalog =
                        merge_remote_catalog(&self.catalog, &manifest, "Remote store catalog");
                    if let Some(epoch) = generated_at_epoch(&manifest.generated_at) {
                        self.state.note_accepted_manifest(epoch);
                        self.persist();
                    }
                    self.status = if offers.is_empty() && held.is_empty() {
                        format!(
                            "Up to date (manifest signature verified, {})",
                            freshness.label()
                        )
                    } else if held.is_empty() {
                        format!(
                            "{} update(s) available (manifest signature verified, {})",
                            offers.len(),
                            freshness.label()
                        )
                    } else {
                        format!(
                            "{} update(s) available, {} held by policy/rollout (manifest signature verified, {})",
                            offers.len(),
                            held.len(),
                            freshness.label()
                        )
                    };
                    self.remote_manifest = Some(manifest);
                    self.library_audit = None;
                    self.reclaim_armed = false;
                }
                RemoteMsg::Checked(Err(e)) => {
                    self.checking = false;
                    self.status = format!("Update check failed: {e}");
                }
                RemoteMsg::Progress(id, downloaded, total) => {
                    // Delta progress counts delta bytes against a
                    // full-size state total; scale by fraction so
                    // the percent is honest either way.
                    let downloaded = match self.store.state(&id) {
                        InstallState::Downloading { progress, .. }
                            if total > 0 && total != progress.total =>
                        {
                            (downloaded as f64 / total as f64 * progress.total as f64) as u64
                        }
                        _ => downloaded,
                    };
                    let _ = self
                        .store
                        .apply(&id, StoreEvent::DownloadProgressed { downloaded });
                }
                RemoteMsg::Downloaded(id, kind, result) => {
                    self.real_downloading.remove(&id);
                    self.library_audit = None;
                    self.reclaim_armed = false;
                    // The user cancelled while the worker ran: an
                    // Ok means the verified install already landed
                    // (record it, say so); a Cancelled error means
                    // nothing landed and the resting state stands.
                    let was_cancelled = !matches!(
                        self.store.state(&id),
                        InstallState::Downloading { .. }
                            | InstallState::Verifying { .. }
                            | InstallState::Installing { .. }
                    );
                    // The journal's to-version, for commit/abort
                    // below (Leap-17): state machine target, or
                    // the signed manifest entry as fallback.
                    let txn_target = match self.store.state(&id) {
                        InstallState::Downloading { target, .. }
                        | InstallState::Verifying { target, .. }
                        | InstallState::Installing { target, .. } => Some(target.clone()),
                        _ => self
                            .remote_manifest
                            .as_ref()
                            .and_then(|m| m.entry(&id))
                            .map(|e| e.version.clone()),
                    };
                    match result {
                        Ok(path) => {
                            // Bytes were SHA-256 verified before
                            // staging and re-verified on install;
                            // walk the state machine to match and
                            // persist the real install/rollback +
                            // history.
                            let target = match self.store.state(&id) {
                                InstallState::Downloading { target, .. }
                                | InstallState::Installing { target, .. } => Some(target),
                                _ => self
                                    .remote_manifest
                                    .as_ref()
                                    .and_then(|m| m.entry(&id))
                                    .map(|e| e.version.clone()),
                            };
                            let _ = self.store.apply(&id, StoreEvent::DownloadFinished);
                            let _ = self.store.apply(&id, StoreEvent::VerificationPassed);
                            let _ = self.store.apply(&id, StoreEvent::InstallFinished);
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            // Commit the journal only once state
                            // recording the to-version is saved;
                            // if saving failed the journal stays
                            // and next launch rolls forward.
                            let mut journal_note = String::new();
                            match (&kind, target) {
                                (DownloadKind::Rollback { from }, Some(version)) => {
                                    self.state.record_rollback(&id, version.clone(), now);
                                    if self.persist() {
                                        if let Err(e) = commit_install(&self.home, &id, &version) {
                                            journal_note = format!(
                                                " Install journal not cleared ({e}); recovery will reconcile on next launch."
                                            );
                                        }
                                        self.status = format!(
                                            "Rolled back {id} v{from} -> v{version}: verified artifact at {path}; recorded in version history"
                                        );
                                    } else {
                                        journal_note =
                                            " Install journal kept; recovery on next launch will record it."
                                                .into();
                                        self.status = format!(
                                            "Rolled back {id} v{from} -> v{version} at {path}, but saving store state failed; history may not survive restart"
                                        );
                                    }
                                }
                                (_, Some(version)) => {
                                    self.state.record_install(&id, version.clone(), now);
                                    if self.persist() {
                                        if let Err(e) = commit_install(&self.home, &id, &version) {
                                            journal_note = format!(
                                                " Install journal not cleared ({e}); recovery will reconcile on next launch."
                                            );
                                        }
                                        self.status = if was_cancelled {
                                            format!("Cancel arrived after install; verified artifact installed at {path}")
                                        } else {
                                            format!("Installed verified artifact at {path}")
                                        };
                                    } else {
                                        journal_note =
                                            " Install journal kept; recovery on next launch will record it."
                                                .into();
                                        self.status = format!(
                                            "Installed verified artifact at {path}, but saving store state failed; it may not survive restart"
                                        );
                                    }
                                }
                                (_, None) => {
                                    journal_note =
                                        " Install journal kept (target version unknown); recovery will reconcile on next launch."
                                            .into();
                                    self.status = format!("Installed verified artifact at {path}");
                                }
                            }
                            self.status.push_str(&journal_note);
                        }
                        Err(e) if was_cancelled && e.contains("cancelled") => {
                            let note = self.abort_or_recover(&id, txn_target.as_ref());
                            self.status = format!("Cancelled {id}; nothing was installed.{note}");
                        }
                        Err(e) => {
                            let stage = if e.contains("hash mismatch") || e.contains("signature") {
                                FailStage::Verify
                            } else {
                                FailStage::Download
                            };
                            let _ = self.store.apply(
                                &id,
                                StoreEvent::Failed {
                                    stage,
                                    reason: e.clone(),
                                    retryable: true,
                                },
                            );
                            // Nothing was recorded: the version
                            // that was installed stays installed.
                            let note = self.abort_or_recover(&id, txn_target.as_ref());
                            self.status = match &kind {
                                DownloadKind::Rollback { from } => format!(
                                    "Rollback failed: {e}; v{from} remains installed and history is unchanged{note}"
                                ),
                                DownloadKind::Install => {
                                    format!("Download failed: {e}{note}")
                                }
                            };
                        }
                    }
                }
            }
        }
    }

    /// Advance simulated downloads / verify / install stages.
    /// Real downloads are driven by `poll_remote`, never simulated.
    fn tick(&mut self, dt: f64) {
        let dt = if dt.is_finite() {
            dt.clamp(0.0, 0.25)
        } else {
            0.0
        };
        self.poll_remote();
        let ids: Vec<String> = self.catalog.apps.iter().map(|a| a.id.clone()).collect();
        for id in ids {
            match self.store.state(&id) {
                InstallState::Downloading { progress, .. }
                    if !self.real_downloading.contains(&id) =>
                {
                    *self.download_secs.entry(id.clone()).or_insert(0.0) += dt;
                    let next = progress.downloaded.saturating_add((DEMO_RATE * dt) as u64);
                    let _ = self
                        .store
                        .apply(&id, StoreEvent::DownloadProgressed { downloaded: next });
                    if next >= progress.total {
                        let _ = self.store.apply(&id, StoreEvent::DownloadFinished);
                        self.stage_secs.insert(id.clone(), 0.0);
                    }
                }
                InstallState::Verifying { .. } => {
                    let t = self.stage_secs.entry(id.clone()).or_insert(0.0);
                    *t += dt;
                    if *t >= 0.7 {
                        let _ = self.store.apply(&id, StoreEvent::VerificationPassed);
                        self.stage_secs.insert(id.clone(), 0.0);
                    }
                }
                InstallState::Installing { target, .. } => {
                    let t = self.stage_secs.entry(id.clone()).or_insert(0.0);
                    *t += dt;
                    if *t >= 0.7 {
                        let _ = self.store.apply(&id, StoreEvent::InstallFinished);
                        if let Some(e) = self.catalog.get(&id) {
                            self.status = format!("{} v{target} installed (preview state)", e.name);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn monogram(name: &str) -> String {
    match name {
        "CrabbyFiles" => "F".into(),
        "Crabby Terminal" => ">_".into(),
        "Crabby Shell" => "Sh".into(),
        "Crabby Store" => "St".into(),
        _ => name
            .split_whitespace()
            .filter(|w| *w != "Crabby")
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase(),
    }
}

fn tile_color(cat: Category) -> Color {
    match cat {
        Category::Files => Color::rgb(0x1d, 0x4e, 0x89),
        Category::System => Color::rgb(0x2f, 0x6f, 0x5e),
        Category::Developer => Color::rgb(0x4a, 0x3a, 0x7a),
        Category::Productivity => Color::rgb(0x8a, 0x5a, 0x1d),
        Category::Suite => CRAB,
    }
}

/// Simple geometric crab mark (no emoji, drawn with the painter).
fn draw_crab(p: &mut Painter, cx: f32, cy: f32, s: f32, bg: Color) {
    // legs
    for i in 0..3 {
        let dy = (i as f32 - 1.0) * s * 0.22;
        p.line(
            Point::new(cx - s * 0.42, cy + dy),
            Point::new(cx - s * 0.78, cy + dy + s * 0.28),
            s * 0.09,
            CRAB,
        );
        p.line(
            Point::new(cx + s * 0.42, cy + dy),
            Point::new(cx + s * 0.78, cy + dy + s * 0.28),
            s * 0.09,
            CRAB,
        );
    }
    // claws, with a background-colored notch so they read as pincers
    p.circle(Point::new(cx - s * 0.66, cy - s * 0.42), s * 0.30, CRAB);
    p.circle(Point::new(cx + s * 0.66, cy - s * 0.42), s * 0.30, CRAB);
    p.circle(Point::new(cx - s * 0.80, cy - s * 0.58), s * 0.17, bg);
    p.circle(Point::new(cx + s * 0.80, cy - s * 0.58), s * 0.17, bg);
    // body
    p.rounded_rect(
        Rect::new(cx - s * 0.52, cy - s * 0.36, s * 1.04, s * 0.72),
        s * 0.34,
        CRAB,
    );
    // eyes
    for dx in [-0.18f32, 0.18] {
        p.circle(Point::new(cx + dx * s, cy - s * 0.14), s * 0.11, PAPER);
        p.circle(Point::new(cx + dx * s, cy - s * 0.14), s * 0.055, NAVY_DEEP);
    }
}

// ------------------------------------------------------------------ layout

const NAV_W: f32 = 204.0;
/// Density-scaled (was const 54.0 at 100%).
fn top_h() -> f32 {
    54.0 / 56.0 * crabby_suite_ui::density_metrics().title_h
}
/// Density-scaled (was const 30.0 at 100%).
fn status_h() -> f32 {
    30.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}

struct Layout {
    nav_items: Vec<(View, Rect)>,
    category_items: Vec<(Option<Category>, Rect)>,
    scroll_up: Option<Rect>,
    scroll_down: Option<Rect>,
    /// (first shown index, last shown index, total) for the
    /// scroll position label; total 0 when nothing to show.
    scroll_range: (usize, usize, usize),
    search: Rect,
    cards: Vec<(String, Rect, Rect)>, // app id, card, action button
    back: Option<Rect>,
    detail_action: Option<Rect>,
    detail_uninstall: Option<Rect>,
    detail_artifact: Option<Rect>,
    detail_wishlist: Option<Rect>,
    detail_reviews: Option<Rect>,
    detail_queue: Option<Rect>,
    detail_storage: Option<Rect>,
    detail_gift: Option<Rect>,
    detail_sharing: Option<Rect>,
    detail_bundles: Option<Rect>,
    detail_price: Option<Rect>,
    detail_media: Option<Rect>,
    detail_compat: Option<Rect>,
    detail_editorial: Option<Rect>,
    detail_parental: Option<Rect>,
    detail_preorder: Option<Rect>,
    detail_addons: Option<Rect>,
    detail_notes_diff: Option<Rect>,
    detail_grants: Option<Rect>,
    detail_responses: Option<Rect>,
    detail_facets: Option<Rect>,
    detail_bundle_depth: Option<Rect>,
    detail_region_pricing: Option<Rect>,
    detail_subscriptions: Option<Rect>,
    detail_family_approvals: Option<Rect>,
    detail_update_scheduling: Option<Rect>,
    detail_download_history: Option<Rect>,
    detail_developer_verification: Option<Rect>,
    detail_ratings_histogram: Option<Rect>,
    check_updates: Option<Rect>,
    updates_btn: Option<Rect>,
    channel_btn: Option<Rect>,
    host_btn: Option<Rect>,
    audit_btn: Option<Rect>,
    batch_btn: Option<Rect>,
    verify_btn: Option<Rect>,
    reclaim_btn: Option<Rect>,
    portability_btns: Vec<(&'static str, Rect)>,
}

/// Height of the Library audit panel when an audit has run
/// (summary + up to four finding lines).
fn audit_panel_h(app: &App) -> f32 {
    if app.view == View::Library && app.library_audit.is_some() {
        148.0
    } else {
        0.0
    }
}

/// Portability panel height in the Library view (export /
/// import preview / apply), below the audit panel.
fn portability_panel_h(app: &App) -> f32 {
    if app.view == View::Library {
        104.0
    } else {
        0.0
    }
}

fn portability_panel_rect(app: &App, cx: f32, cw: f32) -> Rect {
    Rect::new(
        cx,
        top_h() + 58.0 + audit_panel_h(app),
        cw,
        portability_panel_h(app) - 14.0,
    )
}

fn layout(app: &App, w: f32, h: f32) -> Layout {
    let mut nav_items = Vec::new();
    for (i, view) in [View::Home, View::Updates, View::Library]
        .iter()
        .enumerate()
    {
        nav_items.push((
            *view,
            Rect::new(10.0, top_h() + 14.0 + i as f32 * 42.0, NAV_W - 20.0, 36.0),
        ));
    }
    let mut category_items = Vec::new();
    let cat_top = top_h() + 14.0 + 3.0 * 42.0 + 30.0;
    for (i, category) in std::iter::once(None)
        .chain(Category::ALL.into_iter().map(Some))
        .enumerate()
    {
        category_items.push((
            category,
            Rect::new(10.0, cat_top + i as f32 * 32.0, NAV_W - 20.0, 28.0),
        ));
    }
    let search = Rect::new(w - 316.0, 11.0, 300.0, 32.0);
    let mut cards = Vec::new();
    let mut back = None;
    let mut detail_action = None;
    let mut detail_uninstall = None;
    let mut detail_artifact = None;
    let mut detail_wishlist = None;
    let mut detail_reviews = None;
    let mut detail_queue = None;
    let mut detail_storage = None;
    let mut detail_gift = None;
    let mut detail_sharing = None;
    let mut detail_bundles = None;
    let mut detail_price = None;
    let mut detail_media = None;
    let mut detail_compat = None;
    let mut detail_editorial = None;
    let mut detail_parental = None;
    let mut detail_preorder = None;
    let mut detail_addons = None;
    let mut detail_notes_diff = None;
    let mut detail_grants = None;
    let mut detail_responses = None;
    let mut detail_facets = None;
    let mut detail_bundle_depth = None;
    let mut detail_region_pricing = None;
    let mut detail_subscriptions = None;
    let mut detail_family_approvals = None;
    let mut detail_update_scheduling = None;
    let mut detail_download_history = None;
    let mut detail_developer_verification = None;
    let mut detail_ratings_histogram = None;
    let mut check_updates = None;
    let mut updates_btn = None;
    let mut channel_btn = None;
    let mut host_btn = None;
    let mut audit_btn = None;
    let mut batch_btn = None;
    let mut verify_btn = None;
    let mut reclaim_btn = None;
    let mut portability_btns: Vec<(&'static str, Rect)> = Vec::new();
    let mut scroll_up = None;
    let mut scroll_down = None;
    let mut scroll_range = (0usize, 0usize, 0usize);
    let cx = NAV_W + 20.0;
    let cw = w - cx - 20.0;
    if app.view == View::Detail {
        back = Some(Rect::new(cx, top_h() + 14.0, 86.0, 32.0));
        detail_action = Some(Rect::new(cx + 128.0, top_h() + 158.0, 168.0, 38.0));
        detail_uninstall = Some(Rect::new(cx + 308.0, top_h() + 158.0, 128.0, 38.0));
        detail_artifact = Some(Rect::new(cx + 448.0, top_h() + 158.0, 176.0, 38.0));
        detail_wishlist = Some(Rect::new(cx + 640.0, top_h() + 158.0, 150.0, 38.0));
        detail_reviews = Some(Rect::new(cx + 128.0, top_h() + 204.0, 150.0, 38.0));
        detail_queue = Some(Rect::new(cx + 290.0, top_h() + 204.0, 190.0, 38.0));
        detail_storage = Some(Rect::new(cx + 492.0, top_h() + 204.0, 150.0, 38.0));
        detail_gift = Some(Rect::new(cx + 654.0, top_h() + 204.0, 150.0, 38.0));
        detail_sharing = Some(Rect::new(cx + 128.0, top_h() + 250.0, 150.0, 38.0));
        detail_bundles = Some(Rect::new(cx + 290.0, top_h() + 250.0, 150.0, 38.0));
        detail_price = Some(Rect::new(cx + 452.0, top_h() + 250.0, 170.0, 38.0));
        detail_media = Some(Rect::new(cx + 634.0, top_h() + 250.0, 170.0, 38.0));
        detail_compat = Some(Rect::new(cx + 128.0, top_h() + 296.0, 220.0, 38.0));
        detail_editorial = Some(Rect::new(cx + 360.0, top_h() + 296.0, 220.0, 38.0));
        detail_parental = Some(Rect::new(cx + 592.0, top_h() + 296.0, 212.0, 38.0));
        // Four across at 160px inside the 804px content
        // column: a fifth row would overlap the About /
        // What's-new text below the header.
        detail_preorder = Some(Rect::new(cx + 128.0, top_h() + 342.0, 160.0, 38.0));
        detail_addons = Some(Rect::new(cx + 296.0, top_h() + 342.0, 160.0, 38.0));
        detail_notes_diff = Some(Rect::new(cx + 464.0, top_h() + 342.0, 160.0, 38.0));
        detail_grants = Some(Rect::new(cx + 632.0, top_h() + 342.0, 160.0, 38.0));
        // Leap-42 sixth row; the About body shifts down
        // by the same 46px in draw_detail.
        detail_responses = Some(Rect::new(cx + 128.0, top_h() + 388.0, 160.0, 38.0));
        detail_facets = Some(Rect::new(cx + 296.0, top_h() + 388.0, 160.0, 38.0));
        // Leap-43 fills the two free sixth-row slots.
        detail_bundle_depth = Some(Rect::new(cx + 464.0, top_h() + 388.0, 160.0, 38.0));
        detail_region_pricing = Some(Rect::new(cx + 632.0, top_h() + 388.0, 160.0, 38.0));
        // Leap-44 seventh row; the About body shifts down
        // by the same 46px in draw_detail.
        detail_subscriptions = Some(Rect::new(cx + 128.0, top_h() + 434.0, 160.0, 38.0));
        // Leap-45 fills the free seventh-row slots.
        detail_family_approvals = Some(Rect::new(cx + 464.0, top_h() + 434.0, 160.0, 38.0));
        // Leap-45 fills the free seventh-row slots.
        detail_update_scheduling = Some(Rect::new(cx + 296.0, top_h() + 434.0, 160.0, 38.0));
        // Leap-46 fills the free seventh-row slot and adds
        // an eighth row; the About body shifts down 46px.
        detail_download_history = Some(Rect::new(cx + 632.0, top_h() + 434.0, 160.0, 38.0));
        detail_developer_verification = Some(Rect::new(cx + 128.0, top_h() + 480.0, 160.0, 38.0));
        detail_ratings_histogram = Some(Rect::new(cx + 296.0, top_h() + 480.0, 160.0, 38.0));
    } else if app.view == View::Home {
        let cols = 3usize;
        let gap = 14.0;
        let card_h = 154.0;
        let top = top_h() + 14.0 + 108.0 + 16.0;
        let visible = app.visible();
        let total = visible.len();
        let rows_fit = (((h - status_h() - top + gap) / (card_h + gap)).floor() as usize).max(1);
        let total_rows = total.div_ceil(cols);
        let max_scroll = total_rows.saturating_sub(rows_fit);
        let scroll = app.scroll_rows.min(max_scroll);
        let overflow = max_scroll > 0;
        let card_area_w = if overflow { cw - 44.0 } else { cw };
        let card_w = (card_area_w - gap * (cols as f32 - 1.0)) / cols as f32;
        let start = scroll * cols;
        for (i, entry) in visible.iter().skip(start).take(rows_fit * cols).enumerate() {
            let x = cx + (i % cols) as f32 * (card_w + gap);
            let y = top + (i / cols) as f32 * (card_h + gap);
            let card = Rect::new(x, y, card_w, card_h);
            let btn = Rect::new(x + card_w - 108.0, y + card_h - 42.0, 92.0, 30.0);
            cards.push((entry.id.clone(), card, btn));
        }
        if overflow {
            scroll_up = Some(Rect::new(w - 52.0, top, 32.0, 36.0));
            scroll_down = Some(Rect::new(w - 52.0, h - status_h() - 44.0, 32.0, 36.0));
            scroll_range = (start + 1, start + cards.len(), total);
        }
    } else {
        // Updates / Library: full-width rows.
        if app.view == View::Updates {
            check_updates = Some(Rect::new(cx + cw - 150.0, top_h() + 12.0, 150.0, 34.0));
            channel_btn = Some(Rect::new(cx + cw - 332.0, top_h() + 12.0, 170.0, 34.0));
            host_btn = Some(Rect::new(cx + cw - 474.0, top_h() + 12.0, 130.0, 34.0));
            updates_btn = Some(Rect::new(cx + cw - 606.0, top_h() + 12.0, 120.0, 34.0));
            batch_btn = Some(Rect::new(cx + cw - 738.0, top_h() + 12.0, 120.0, 34.0));
        }
        if app.view == View::Library {
            audit_btn = Some(Rect::new(cx + cw - 522.0, top_h() + 12.0, 150.0, 34.0));
            batch_btn = Some(Rect::new(cx + cw - 684.0, top_h() + 12.0, 150.0, 34.0));
            verify_btn = Some(Rect::new(cx + cw - 364.0, top_h() + 12.0, 176.0, 34.0));
            reclaim_btn = Some(Rect::new(cx + cw - 176.0, top_h() + 12.0, 176.0, 34.0));
            let panel = portability_panel_rect(app, cx, cw);
            for (i, id) in [
                "portability-export",
                "portability-import",
                "portability-apply",
            ]
            .into_iter()
            .enumerate()
            {
                portability_btns.push((
                    id,
                    Rect::new(
                        panel.origin.x + 16.0 + i as f32 * 164.0,
                        panel.origin.y + 46.0,
                        152.0,
                        32.0,
                    ),
                ));
            }
        }
        let top = top_h() + 14.0 + 44.0 + audit_panel_h(app) + portability_panel_h(app);
        let visible = app.visible();
        let total = visible.len();
        let rows_fit = (((h - status_h() - top + 12.0) / 78.0).floor() as usize).max(1);
        let max_scroll = total.saturating_sub(rows_fit);
        let scroll = app.scroll_rows.min(max_scroll);
        let overflow = max_scroll > 0;
        let row_w = if overflow { cw - 44.0 } else { cw };
        for (i, entry) in visible.iter().skip(scroll).take(rows_fit).enumerate() {
            let y = top + i as f32 * 78.0;
            let card = Rect::new(cx, y, row_w, 66.0);
            let btn = Rect::new(cx + row_w - 124.0, y + 18.0, 108.0, 32.0);
            cards.push((entry.id.clone(), card, btn));
        }
        if overflow {
            scroll_up = Some(Rect::new(w - 52.0, top, 32.0, 36.0));
            scroll_down = Some(Rect::new(w - 52.0, h - status_h() - 44.0, 32.0, 36.0));
            scroll_range = (scroll + 1, scroll + cards.len(), total);
        }
    }
    Layout {
        nav_items,
        category_items,
        scroll_up,
        scroll_down,
        scroll_range,
        search,
        cards,
        back,
        detail_action,
        detail_uninstall,
        detail_artifact,
        detail_wishlist,
        detail_reviews,
        detail_queue,
        detail_storage,
        detail_gift,
        detail_sharing,
        detail_bundles,
        detail_price,
        detail_media,
        detail_compat,
        detail_editorial,
        detail_parental,
        detail_preorder,
        detail_addons,
        detail_notes_diff,
        detail_grants,
        detail_responses,
        detail_facets,
        detail_bundle_depth,
        detail_region_pricing,
        detail_subscriptions,
        detail_family_approvals,
        detail_update_scheduling,
        detail_download_history,
        detail_developer_verification,
        detail_ratings_histogram,
        check_updates,
        updates_btn,
        channel_btn,
        host_btn,
        audit_btn,
        batch_btn,
        verify_btn,
        reclaim_btn,
        portability_btns,
    }
}

fn action_label(locale: Locale, state: &InstallState, entry: &AppEntry) -> (&'static str, bool) {
    // (label, primary-filled)
    match state {
        InstallState::NotInstalled if entry.installable() => (tr(locale, "get"), true),
        InstallState::NotInstalled => (tr(locale, "planned"), false),
        InstallState::UpdateAvailable { .. } => (tr(locale, "update"), true),
        InstallState::Downloading { .. } | InstallState::Queued { .. } => {
            (tr(locale, "cancel"), false)
        }
        InstallState::Failed {
            retryable: true, ..
        } => (tr(locale, "retry"), true),
        InstallState::Failed { .. } => (tr(locale, "dismiss"), false),
        InstallState::Installed { .. } => (tr(locale, "installed"), false),
        _ => (tr(locale, "working"), false),
    }
}

fn draw_button(p: &mut Painter, text: &Text, app: &App, rect: Rect, label: &str, primary: bool) {
    let hovered = rect.contains(app.hover);
    // Suite palette through SuiteA11y: high contrast / reduced
    // transparency apply to buttons.
    let pal = app.a11y.palette(app.theme.kind);
    let style = if primary {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    let (fg, _) = suite::button_surface(
        p,
        rect,
        style,
        &pal,
        suite::BtnState {
            hover: hovered,
            ..Default::default()
        },
    );
    text.draw_center(
        p,
        label,
        rect.origin.x + rect.size.width / 2.0,
        rect.origin.y + rect.size.height / 2.0 + 5.0,
        13.5,
        fg,
    );
}

fn draw_chip(
    p: &mut Painter,
    text: &Text,
    theme: &Theme,
    x: f32,
    y: f32,
    label: &str,
    accent: bool,
) -> f32 {
    let w = text.width(label, 11.5) + 16.0;
    let rect = Rect::new(x, y, w, 20.0);
    let fill = if accent {
        CRAB.with_alpha(38).blend_over(theme.content)
    } else {
        theme.surface_hover
    };
    p.rounded_rect(rect, 10.0, fill);
    text.draw_center(
        p,
        label,
        x + w / 2.0,
        y + 14.5,
        11.5,
        if accent { CRAB } else { theme.text_muted },
    );
    w
}

fn draw_progress(p: &mut Painter, theme: &Theme, rect: Rect, fraction: f64) {
    p.rounded_rect(rect, rect.size.height / 2.0, theme.surface_hover);
    let fw = (rect.size.width * fraction.clamp(0.0, 1.0) as f32).max(6.0);
    p.rounded_rect(
        Rect::new(rect.origin.x, rect.origin.y, fw, rect.size.height),
        rect.size.height / 2.0,
        theme.accent,
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let theme = &app.theme;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    p.clear(if theme.is_glass() {
        NAVY_DEEP
    } else {
        theme.background
    });
    let lay = layout(app, w, h);

    // --- top bar (navy brand band, Windows-familiar chrome below)
    p.fill_rect(Rect::new(0.0, 0.0, w, top_h()), NAVY);
    draw_crab(&mut p, 34.0, top_h() / 2.0 + 2.0, 26.0, NAVY);
    text.draw(&mut p, "Crabby Store", 66.0, 35.0, 19.0, PAPER);
    text.draw(
        &mut p,
        app.t("tagline"),
        66.0 + text.width("Crabby Store", 19.0) + 14.0,
        35.0,
        13.0,
        PAPER.with_alpha(170).blend_over(NAVY),
    );
    // search
    p.rounded_rect(lay.search, 6.0, PAPER.with_alpha(24).blend_over(NAVY));
    p.border(lay.search, 6.0, 1.0, PAPER.with_alpha(70).blend_over(NAVY));
    let query_label = if app.query.is_empty() {
        app.t("search_hint").to_string()
    } else {
        format!("{}|", app.query)
    };
    text.draw(
        &mut p,
        &query_label,
        lay.search.origin.x + 12.0,
        lay.search.origin.y + 21.0,
        13.5,
        if app.query.is_empty() {
            PAPER.with_alpha(150).blend_over(NAVY)
        } else {
            PAPER
        },
    );

    // --- left nav
    p.fill_rect(
        Rect::new(0.0, top_h(), NAV_W, h - top_h() - status_h()),
        if theme.is_glass() {
            theme.surface
        } else {
            theme.surface
        },
    );
    p.fill_rect(
        Rect::new(NAV_W - 1.0, top_h(), 1.0, h - top_h() - status_h()),
        theme.border,
    );
    let nav_labels = [
        (View::Home, app.t("nav_home")),
        (View::Updates, app.t("nav_updates")),
        (View::Library, app.t("nav_library")),
    ];
    for ((view, rect), (_, label)) in lay.nav_items.iter().zip(nav_labels.iter()) {
        let active = app.view == *view || (app.view == View::Detail && *view == View::Home);
        suite::list_row(
            &mut p,
            *rect,
            &app.a11y.palette(theme.kind),
            rect.contains(app.hover),
            active,
        );
        text.draw(
            &mut p,
            label,
            rect.origin.x + 16.0,
            rect.origin.y + 23.0,
            14.0,
            theme.text,
        );
        if *view == View::Updates && app.store.updates_pending() > 0 {
            let n = app.store.updates_pending().to_string();
            let bx = rect.origin.x + rect.size.width - 30.0;
            p.circle(Point::new(bx, rect.origin.y + 18.0), 10.0, CRAB);
            text.draw_center(&mut p, &n, bx, rect.origin.y + 22.5, 11.5, Color::WHITE);
        }
    }
    // category filter
    text.draw(
        &mut p,
        app.t("categories"),
        16.0,
        top_h() + 14.0 + 3.0 * 42.0 + 20.0,
        12.0,
        theme.text_faint,
    );
    for (category, rect) in &lay.category_items {
        let label = category_label(app.locale, *category);
        let active = app.category == *category;
        suite::list_row(
            &mut p,
            *rect,
            &app.a11y.palette(theme.kind),
            rect.contains(app.hover),
            active,
        );
        text.draw(
            &mut p,
            label,
            rect.origin.x + 16.0,
            rect.origin.y + 19.0,
            13.0,
            theme.text,
        );
    }
    // nav footer: honest source label
    let foot_y = h - status_h() - 74.0;
    for (i, line) in text
        .wrap(&app.catalog.source_label, 11.5, NAV_W - 28.0, 3)
        .iter()
        .enumerate()
    {
        text.draw(
            &mut p,
            line,
            14.0,
            foot_y + i as f32 * 15.0,
            11.5,
            theme.text_faint,
        );
    }

    // --- content
    let cx = NAV_W + 20.0;
    let cw = w - cx - 20.0;
    match app.view {
        View::Home => draw_home(app, text, &mut p, &lay, cx, cw),
        View::Updates | View::Library => draw_list(app, text, &mut p, &lay, cx, cw),
        View::Detail => draw_detail(app, text, &mut p, &lay, cx, cw, h),
    }

    if let (Some(up), Some(down)) = (lay.scroll_up, lay.scroll_down) {
        draw_button(&mut p, text, app, up, "^", false);
        draw_button(&mut p, text, app, down, "v", false);
        let (first, last, total) = lay.scroll_range;
        text.draw_center(
            &mut p,
            &format!("{first}-{last} of {total}"),
            w - 36.0,
            (up.bottom() + down.origin.y) / 2.0,
            11.0,
            theme.text_muted,
        );
    }
    // --- status bar
    p.fill_rect(Rect::new(0.0, h - status_h(), w, status_h()), theme.surface);
    p.fill_rect(Rect::new(0.0, h - status_h(), w, 1.0), theme.border);
    text.draw(&mut p, &app.status, 14.0, h - 10.0, 12.0, theme.text_muted);
    text.draw_right(
        &mut p,
        app.t("status_unsigned"),
        w - 14.0,
        h - 10.0,
        12.0,
        theme.text_faint,
    );
    if app.channel_dialog {
        draw_channel_dialog(app, text, &mut p, w, h);
    }
    if app.host_dialog {
        draw_host_dialog(app, text, &mut p, w, h);
    }
    if app.updates_dialog {
        draw_updates_dialog(app, text, &mut p, w, h);
    }
    if app.library_dialog {
        draw_library_dialog(app, text, &mut p, w, h);
    }
    if app.artifact_dialog {
        draw_artifact_dialog(app, text, &mut p, w, h);
    }
    if app.batch_dialog {
        draw_batch_dialog(app, text, &mut p, w, h);
    }
    if app.wishlist_dialog {
        draw_wishlist_dialog(app, text, &mut p, w, h);
    }
    if app.reviews_dialog {
        draw_reviews_dialog(app, text, &mut p, w, h);
    }
    if app.queue_dialog {
        draw_queue_dialog(app, text, &mut p, w, h);
    }
    if app.storage_dialog {
        draw_storage_dialog(app, text, &mut p, w, h);
    }
    if app.gift_dialog {
        draw_gift_dialog(app, text, &mut p, w, h);
    }
    if app.sharing_dialog {
        draw_sharing_dialog(app, text, &mut p, w, h);
    }
    if app.bundles_dialog {
        draw_bundles_dialog(app, text, &mut p, w, h);
    }
    if app.price_dialog {
        draw_price_dialog(app, text, &mut p, w, h);
    }
    if app.media_dialog {
        draw_media_dialog(app, text, &mut p, w, h);
    }
    if app.compat_dialog {
        draw_compat_dialog(app, text, &mut p, w, h);
    }
    if app.editorial_dialog {
        draw_editorial_dialog(app, text, &mut p, w, h);
    }
    if app.parental_dialog {
        draw_parental_dialog(app, text, &mut p, w, h);
    }
    if app.preorder_dialog {
        draw_preorder_dialog(app, text, &mut p, w, h);
    }
    if app.addons_dialog {
        draw_addons_dialog(app, text, &mut p, w, h);
    }
    if app.notes_diff_dialog {
        draw_notes_diff_dialog(app, text, &mut p, w, h);
    }
    if app.grants_dialog {
        draw_grants_dialog(app, text, &mut p, w, h);
    }
    if app.responses_dialog {
        draw_responses_dialog(app, text, &mut p, w, h);
    }
    if app.facets_dialog {
        draw_facets_dialog(app, text, &mut p, w, h);
    }
    if app.bundle_depth_dialog {
        draw_bundle_depth_dialog(app, text, &mut p, w, h);
    }
    if app.region_pricing_dialog {
        draw_region_pricing_dialog(app, text, &mut p, w, h);
    }
    if app.subscriptions_dialog {
        draw_subscriptions_dialog(app, text, &mut p, w, h);
    }
    if app.family_approvals_dialog {
        draw_family_approvals_dialog(app, text, &mut p, w, h);
    }
    if app.update_scheduling_dialog {
        draw_update_scheduling_dialog(app, text, &mut p, w, h);
    }
    if app.download_history_dialog {
        draw_download_history_dialog(app, text, &mut p, w, h);
    }
    if app.ratings_histogram_dialog {
        draw_ratings_histogram_dialog(app, text, &mut p, w, h);
    }
    if app.developer_verification_dialog {
        draw_developer_verification_dialog(app, text, &mut p, w, h);
    }
    // One registry for pointer/keyboard/AT: sync, ring, publish.
    app.sync_a11y(w, h);
    let suite_pal = app.a11y.palette(app.theme.kind);
    app.a11y.draw_focus_ring(&mut p, &suite_pal);
    if let (Some(node), _issues) = app.a11y.publish("Crabby Store", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
}

fn artifact_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let candidates = app.artifact_candidates().0.len().max(1);
    let dw = (w - 160.0).min(740.0);
    let dh = (360.0 + candidates as f32 * 32.0).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn artifact_field_rect(d: Rect) -> Rect {
    Rect::new(d.x() + 24.0, d.bottom() - 172.0, d.width() - 48.0, 38.0)
}
fn artifact_picker_rects(d: Rect, count: usize) -> Vec<Rect> {
    let field = artifact_field_rect(d);
    let count = count.min(5);
    let start = field.y() - 36.0 - count as f32 * 32.0;
    (0..count)
        .map(|i| {
            Rect::new(
                d.x() + 24.0,
                start + i as f32 * 32.0,
                d.width() - 48.0,
                28.0,
            )
        })
        .collect()
}
fn artifact_button_rects(d: Rect) -> [Rect; 3] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 150.0, 36.0),
        Rect::new(d.x() + 186.0, y, 170.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}

fn draw_artifact_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = artifact_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("artifact_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 74.0;
    for line in text.wrap(&app.artifact_manifest_line(), 13.0, d.width() - 48.0, 2) {
        text.draw(p, &line, d.x() + 24.0, ly, 13.0, theme.text);
        ly += 20.0;
    }
    for line in text.wrap(app.t("artifact_note"), 12.0, d.width() - 48.0, 3) {
        text.draw(p, &line, d.x() + 24.0, ly, 12.0, theme.text_muted);
        ly += 19.0;
    }
    // Picker rows above the path field.
    let (candidates, _total) = app.artifact_candidates();
    let rects = artifact_picker_rects(d, candidates.len());
    if candidates.is_empty() {
        text.draw(
            p,
            app.t("artifact_pick_none"),
            d.x() + 24.0,
            artifact_field_rect(d).y() - 44.0,
            12.5,
            theme.text_muted,
        );
    }
    for (i, rect) in rects.iter().enumerate() {
        let path = &candidates[i];
        let selected = path == app.artifact_path.trim();
        p.rounded_rect(
            *rect,
            7.0,
            if selected {
                theme.accent.with_alpha(36)
            } else {
                pal.paper
            },
        );
        p.border(
            *rect,
            7.0,
            if selected { 1.6 } else { 1.0 },
            if selected { theme.accent } else { theme.border },
        );
        let shown = text.wrap(path, 12.5, rect.width() - 24.0, 1);
        if let Some(line) = shown.first() {
            text.draw(
                p,
                line,
                rect.x() + 12.0,
                rect.center().y + 4.0,
                12.5,
                theme.text,
            );
        }
    }
    let field = artifact_field_rect(d);
    text.draw(
        p,
        app.t("artifact_path_label"),
        field.x(),
        field.y() - 10.0,
        12.0,
        theme.text_muted,
    );
    let focused = app.a11y.focused_id() == Some("artifact-path");
    p.rounded_rect(field, 8.0, pal.paper);
    p.border(
        field,
        8.0,
        if focused { 2.0 } else { 1.0 },
        if focused { theme.accent } else { theme.border },
    );
    let shown = text.wrap(&app.artifact_path, 13.0, field.width() - 24.0, 1);
    if let Some(line) = shown.first() {
        text.draw(
            p,
            line,
            field.x() + 12.0,
            field.center().y + 5.0,
            13.0,
            theme.text,
        );
    }
    if !app.artifact_note.is_empty() {
        let mut ny = d.bottom() - 104.0;
        for line in text.wrap(&app.artifact_note, 12.5, d.width() - 48.0, 2) {
            text.draw(p, &line, d.x() + 24.0, ny, 12.5, theme.text);
            ny += 19.0;
        }
    }
    let rects = artifact_button_rects(d);
    draw_button(p, text, app, rects[0], app.t("artifact_verify"), false);
    draw_button(
        p,
        text,
        app,
        rects[1],
        app.t("artifact_confirm"),
        app.artifact_pending.is_some(),
    );
    draw_button(p, text, app, rects[2], app.t("host_close"), false);
}

fn updates_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let wrapped: usize = app
        .updates_lines()
        .iter()
        .take(14)
        .map(|l| l.chars().count().div_ceil(92).clamp(1, 2))
        .sum();
    let dw = (w - 160.0).min(760.0);
    let dh = (190.0 + wrapped as f32 * 25.0).min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn updates_close_rect(d: Rect) -> Rect {
    Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0)
}
fn draw_updates_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = updates_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("updates_plan_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 78.0;
    for line in app.updates_lines().iter().take(14) {
        if ly > d.bottom() - 76.0 {
            break;
        }
        for wrapped in text.wrap(line, 12.5, d.width() - 48.0, 2) {
            if ly > d.bottom() - 76.0 {
                break;
            }
            text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text);
            ly += 21.0;
        }
        ly += 4.0;
    }
    draw_button(
        p,
        text,
        app,
        updates_close_rect(d),
        app.t("host_close"),
        false,
    );
}

fn library_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let wrapped: usize = app
        .library_lines()
        .iter()
        .take(16)
        .map(|l| l.chars().count().div_ceil(92).clamp(1, 3))
        .sum();
    let dw = (w - 160.0).min(760.0);
    let dh = (190.0 + wrapped as f32 * 25.0).min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn library_button_rects(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(d.right() - 314.0, d.bottom() - 56.0, 170.0, 36.0),
        Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
    )
}
fn draw_library_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = library_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("library_detail_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 78.0;
    for line in app.library_lines().iter().take(16) {
        if ly > d.bottom() - 76.0 {
            break;
        }
        for wrapped in text.wrap(line, 12.5, d.width() - 48.0, 3) {
            if ly > d.bottom() - 76.0 {
                break;
            }
            text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text);
            ly += 21.0;
        }
        ly += 4.0;
    }
    let (reclaim, close) = library_button_rects(d);
    let reclaim_label = if app.reclaim_armed {
        app.t("confirm_reclaim").to_string()
    } else {
        match &app.library_audit {
            Some(a) if a.reclaimable_bytes > 0 => {
                format!("Reclaim {}", format_bytes(a.reclaimable_bytes))
            }
            _ => app.t("reclaim_space").to_string(),
        }
    };
    draw_button(p, text, app, reclaim, &reclaim_label, app.reclaim_armed);
    draw_button(p, text, app, close, app.t("host_close"), false);
}

fn lines_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(760.0);
    let dh = 470.0f32.min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn lines_button_rects(d: Rect) -> [Rect; 3] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 210.0, 36.0),
        Rect::new(d.x() + 246.0, y, 200.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}
fn picker_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 160.0).min(760.0);
    let dh = 580.0f32.min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}
fn picker_row_rect(d: Rect, i: usize) -> Rect {
    Rect::new(
        d.x() + 24.0,
        d.y() + 150.0 + i as f32 * 34.0,
        d.width() - 48.0,
        30.0,
    )
}
fn picker_button_rects(d: Rect) -> [Rect; 4] {
    let y = d.bottom() - 56.0;
    [
        Rect::new(d.x() + 24.0, y, 190.0, 36.0),
        Rect::new(d.x() + 226.0, y, 140.0, 36.0),
        Rect::new(d.x() + 378.0, y, 160.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    ]
}

fn draw_lines_dialog(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    title_key: &'static str,
    note_key: &'static str,
    lines: &[String],
    buttons: [(&str, bool); 3],
) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = lines_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t(title_key),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 72.0;
    for wrapped in text.wrap(app.t(note_key), 12.5, d.width() - 48.0, 3) {
        text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text_muted);
        ly += 19.0;
    }
    ly += 10.0;
    for line in lines.iter().skip(1) {
        if ly > d.bottom() - 76.0 {
            break;
        }
        for wrapped in text.wrap(line, 12.5, d.width() - 48.0, 2) {
            if ly > d.bottom() - 76.0 {
                break;
            }
            text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text);
            ly += 19.0;
        }
    }
    let rects = lines_button_rects(d);
    draw_button(p, text, app, rects[0], buttons[0].0, buttons[0].1);
    draw_button(p, text, app, rects[1], buttons[1].0, buttons[1].1);
    draw_button(p, text, app, rects[2], buttons[2].0, buttons[2].1);
}

fn draw_reviews_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "reviews_title",
        "reviews_note",
        &app.reviews_lines(),
        [
            (app.t("reviews_submit"), false),
            (app.t("reviews_approve"), false),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_queue_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "queue_title",
        "queue_note",
        &app.queue_lines(),
        [
            (app.t("queue_enqueue"), false),
            (app.t("queue_pause_resume"), false),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_storage_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "storage_title",
        "storage_note",
        &app.storage_lines(),
        [
            (app.t("storage_record"), false),
            (app.t("storage_plan"), app.storage_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_gift_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "gift_title",
        "gift_note",
        &app.gift_lines(),
        [
            (app.t("gift_validate"), false),
            (app.t("gift_plan"), app.gift_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_sharing_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "sharing_title",
        "sharing_note",
        &app.sharing_lines(),
        [
            (app.t("sharing_record"), false),
            (app.t("sharing_plan"), app.sharing_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_bundles_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "bundles_title",
        "bundles_note",
        &app.bundles_lines(),
        [
            (app.t("bundles_quote"), false),
            (app.t("bundles_plan"), app.bundles_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_price_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "price_title",
        "price_note",
        &app.price_lines(),
        [
            (app.t("price_record"), false),
            (app.t("price_plan"), app.price_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_media_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "detail_title",
        "detail_note",
        &app.media_lines(),
        [
            (app.t("detail_record"), false),
            (app.t("detail_plan"), app.media_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_compat_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "compat_title",
        "compat_note",
        &app.compat_lines(),
        [
            (app.t("compat_record"), false),
            (app.t("compat_plan"), app.compat_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_editorial_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "editorial_title",
        "editorial_note",
        &app.editorial_lines(),
        [
            (app.t("editorial_record"), false),
            (app.t("editorial_plan"), app.editorial_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_parental_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "parental_title",
        "parental_note",
        &app.parental_lines(),
        [
            (app.t("parental_record"), false),
            (app.t("parental_plan"), app.parental_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_preorder_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "preorder_title",
        "preorder_note",
        &app.preorder_lines(),
        [
            (app.t("preorder_record"), false),
            (app.t("preorder_plan"), app.preorder_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_addons_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "addons_title",
        "addons_note",
        &app.addons_lines(),
        [
            (app.t("addons_record"), false),
            (app.t("addons_plan"), app.addons_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_notes_diff_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "notes_diff_title",
        "notes_diff_note",
        &app.notes_diff_lines(),
        [
            (app.t("notes_diff_record"), false),
            (app.t("notes_diff_plan"), app.notes_diff_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_grants_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "grants_title",
        "grants_note",
        &app.grants_lines(),
        [
            (app.t("grants_record"), false),
            (app.t("grants_plan"), app.grants_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_responses_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "responses_title",
        "responses_note",
        &app.responses_lines(),
        [
            (app.t("responses_record"), false),
            (app.t("responses_plan"), app.responses_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_facets_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "facets_title",
        "facets_note",
        &app.facets_lines(),
        [
            (app.t("facets_record"), false),
            (app.t("facets_plan"), app.facets_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_bundle_depth_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "bundle_depth_title",
        "bundle_depth_note",
        &app.bundle_depth_lines(),
        [
            (app.t("bundle_depth_record"), false),
            (app.t("bundle_depth_plan"), app.bundle_depth_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_region_pricing_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "region_title",
        "region_note",
        &app.region_pricing_lines(),
        [
            (app.t("region_record"), false),
            (app.t("region_plan"), app.region_pricing_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_subscriptions_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "subs_title",
        "subs_note",
        &app.subscriptions_lines(),
        [
            (app.t("subs_record"), false),
            (app.t("subs_plan"), app.subscriptions_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_update_scheduling_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "upd_sched_title",
        "upd_sched_note",
        &app.update_scheduling_lines(),
        [
            (app.t("upd_sched_record"), false),
            (app.t("upd_sched_plan"), app.update_scheduling_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_download_history_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "dl_hist_title",
        "dl_hist_note",
        &app.download_history_lines(),
        [
            (app.t("dl_hist_record"), false),
            (app.t("dl_hist_plan"), app.download_history_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_ratings_histogram_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "ratings_hist_title",
        "ratings_hist_note",
        &app.ratings_histogram_lines(),
        [
            (app.t("ratings_hist_record"), false),
            (app.t("ratings_hist_plan"), app.ratings_histogram_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}
fn draw_developer_verification_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "dev_verif_title",
        "dev_verif_note",
        &app.developer_verification_lines(),
        [
            (app.t("dev_verif_record"), false),
            (
                app.t("dev_verif_plan"),
                app.developer_verification_plan_armed,
            ),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_family_approvals_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    draw_lines_dialog(
        app,
        text,
        p,
        w,
        h,
        "fam_title",
        "fam_note",
        &app.family_approvals_lines(),
        [
            (app.t("fam_record"), false),
            (app.t("fam_plan"), app.family_approvals_plan_armed),
            (app.t("host_close"), false),
        ],
    );
}

fn draw_wishlist_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = picker_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("wishlist_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 72.0;
    for wrapped in text.wrap(app.t("wishlist_note"), 12.5, d.width() - 48.0, 3) {
        text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text_muted);
        ly += 19.0;
    }
    let candidates = app.wishlist_candidates();
    for (i, (id, label)) in candidates.iter().take(8).enumerate() {
        let rect = picker_row_rect(d, i);
        let wished = app.wishlist.contains(id);
        draw_button(
            p,
            text,
            app,
            rect,
            &format!("{} {label}", if wished { "[x]" } else { "[ ]" }),
            wished,
        );
    }
    if candidates.len() > 8 {
        text.draw(
            p,
            &format!("... and {} more (first 8 shown)", candidates.len() - 8),
            d.x() + 24.0,
            d.y() + 150.0 + 8.0 * 34.0 + 16.0,
            12.0,
            theme.text_muted,
        );
    }
    let mut ly = d.y() + 466.0;
    for line in app.wishlist_lines().iter().skip(1).take(4) {
        if ly > d.bottom() - 70.0 {
            break;
        }
        for wrapped in text.wrap(line, 12.0, d.width() - 48.0, 2) {
            if ly > d.bottom() - 70.0 {
                break;
            }
            text.draw(p, &wrapped, d.x() + 24.0, ly, 12.0, theme.text);
            ly += 17.0;
        }
    }
    let rects = picker_button_rects(d);
    draw_button(
        p,
        text,
        app,
        rects[0],
        &app.t("wishlist_collection")
            .replace("{name}", &app.wishlist_collection),
        false,
    );
    draw_button(p, text, app, rects[3], app.t("host_close"), false);
}

fn host_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    // Wrapped probe/policy lines take two rows each; budget
    // for that so the policy note is never cut off.
    let wrapped: usize = app
        .host_lines()
        .iter()
        .take(14)
        .map(|l| l.chars().count().div_ceil(92).clamp(1, 2))
        .sum();
    let dw = (w - 160.0).min(720.0);
    let dh = (190.0 + wrapped as f32 * 25.0).min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn host_button_rects(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(d.right() - 274.0, d.bottom() - 56.0, 130.0, 36.0),
        Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
    )
}

fn draw_host_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = host_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("host_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let mut ly = d.y() + 78.0;
    for line in app.host_lines().iter().take(14) {
        if ly > d.bottom() - 76.0 {
            break;
        }
        // Wrap long probe lines instead of truncating facts.
        for wrapped in text.wrap(line, 12.5, d.width() - 48.0, 2) {
            if ly > d.bottom() - 76.0 {
                break;
            }
            text.draw(p, &wrapped, d.x() + 24.0, ly, 12.5, theme.text);
            ly += 21.0;
        }
        ly += 4.0;
    }
    let (refresh, close) = host_button_rects(d);
    draw_button(p, text, app, refresh, app.t("host_refresh"), false);
    draw_button(p, text, app, close, app.t("host_close"), false);
}

fn channel_dialog_rect(app: &App, w: f32, h: f32) -> Rect {
    let lines = app.channel_lines();
    let dw = (w - 160.0).min(680.0);
    // Extra room for the two consent checkboxes + rollback button
    // when a rollback is actually offered.
    let rollback_extra = if matches!(app.rollback_offer(), Some(RollbackOffer::Eligible { .. })) {
        118.0
    } else {
        0.0
    };
    // +52 for the pin/skip/hold/clear policy button row.
    let dh = (190.0 + lines.len() as f32 * 25.0 + rollback_extra).min(h - 60.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn channel_buttons(app: &App, w: f32, h: f32) -> Vec<(Channel, Rect)> {
    let d = channel_dialog_rect(app, w, h);
    [Channel::Stable, Channel::Beta, Channel::Nightly]
        .into_iter()
        .enumerate()
        .map(|(i, ch)| {
            (
                ch,
                Rect::new(
                    d.x() + 24.0 + i as f32 * 128.0,
                    d.bottom() - 56.0,
                    116.0,
                    36.0,
                ),
            )
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicyAction {
    Pin,
    Skip,
    Hold,
    Clear,
}

fn policy_buttons(app: &App, w: f32, h: f32) -> Vec<(PolicyAction, String, bool, Rect)> {
    let d = channel_dialog_rect(app, w, h);
    let bw = (d.width() - 48.0 - 24.0) / 4.0;
    let hold_active = app.state.hold_active(now_unix());
    let pinned = app.state.pinned.contains_key(&app.selected);
    [
        (PolicyAction::Pin, app.t("pin_selected").to_string(), pinned),
        (PolicyAction::Skip, app.t("skip_offer").to_string(), false),
        (
            PolicyAction::Hold,
            if hold_active {
                app.t("clear_hold").to_string()
            } else {
                app.t("hold_7_days").to_string()
            },
            hold_active,
        ),
        (
            PolicyAction::Clear,
            app.t("clear_policy").to_string(),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (action, label, active))| {
        (
            action,
            label,
            active,
            Rect::new(
                d.x() + 24.0 + i as f32 * (bw + 8.0),
                d.bottom() - 108.0,
                bw,
                36.0,
            ),
        )
    })
    .collect()
}

/// (confirm row, data-risk row, execute button) when a rollback
/// is offered; `None` means no rollback controls are shown.
fn rollback_controls(app: &App, w: f32, h: f32) -> Option<(Rect, Rect, Rect)> {
    if !matches!(app.rollback_offer(), Some(RollbackOffer::Eligible { .. })) {
        return None;
    }
    let d = channel_dialog_rect(app, w, h);
    let row_w = d.width() - 48.0;
    Some((
        Rect::new(d.x() + 24.0, d.bottom() - 224.0, row_w, 28.0),
        Rect::new(d.x() + 24.0, d.bottom() - 192.0, row_w, 28.0),
        Rect::new(d.right() - 214.0, d.bottom() - 156.0, 190.0, 36.0),
    ))
}

fn draw_checkbox(
    p: &mut Painter,
    text: &Text,
    theme: &Theme,
    row: Rect,
    checked: bool,
    label: &str,
    hover: Point,
) {
    if row.contains(hover) {
        p.rounded_rect(row, 6.0, theme.surface_hover);
    }
    let box_rect = Rect::new(row.x() + 2.0, row.y() + 5.0, 18.0, 18.0);
    p.rounded_rect(
        box_rect,
        4.0,
        if checked { theme.accent } else { theme.content },
    );
    p.border(box_rect, 4.0, 1.0, theme.border);
    if checked {
        p.line(
            Point::new(box_rect.x() + 4.0, box_rect.y() + 9.0),
            Point::new(box_rect.x() + 8.0, box_rect.y() + 13.0),
            2.0,
            Color::WHITE,
        );
        p.line(
            Point::new(box_rect.x() + 8.0, box_rect.y() + 13.0),
            Point::new(box_rect.x() + 14.0, box_rect.y() + 4.0),
            2.0,
            Color::WHITE,
        );
    }
    text.draw(
        p,
        &text.wrap(label, 12.5, row.width() - 34.0, 1).join(""),
        row.x() + 30.0,
        row.y() + 19.0,
        12.5,
        theme.text,
    );
}

fn draw_channel_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = channel_dialog_rect(app, w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("update_channel"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    let controls = rollback_controls(app, w, h);
    let lines_bottom = if controls.is_some() {
        d.bottom() - 242.0
    } else {
        d.bottom() - 128.0
    };
    let mut ly = d.y() + 78.0;
    for line in app.channel_lines() {
        if ly > lines_bottom {
            break;
        }
        text.draw(
            p,
            &text.wrap(&line, 13.0, d.width() - 48.0, 1).join(""),
            d.x() + 24.0,
            ly,
            13.0,
            theme.text,
        );
        ly += 25.0;
    }
    if let (
        Some((confirm_row, data_row, execute_btn)),
        Some(RollbackOffer::Eligible {
            app_id, from, to, ..
        }),
    ) = (controls, app.rollback_offer())
    {
        let (confirmed, data_ack) = app.rollback_consent_flags(&app_id, &from, &to);
        draw_checkbox(
            p,
            text,
            theme,
            confirm_row,
            confirmed,
            &format!("I confirm rolling back {app_id} from v{from} to v{to}."),
            app.hover,
        );
        draw_checkbox(
            p,
            text,
            theme,
            data_row,
            data_ack,
            &format!(
                "I understand v{to} may not read data written by v{from}; I have backed up app data."
            ),
            app.hover,
        );
        // Filled only when both acknowledgements are collected;
        // clicking earlier explains what is missing.
        draw_button(
            p,
            text,
            app,
            execute_btn,
            &format!("Roll back to v{to}"),
            confirmed && data_ack,
        );
    }
    for (_, label, active, r) in policy_buttons(app, w, h) {
        draw_button(p, text, app, r, &label, active);
    }
    for (ch, r) in channel_buttons(app, w, h) {
        draw_button(p, text, app, r, ch.name(), ch == app.channel);
    }
    draw_button(
        p,
        text,
        app,
        Rect::new(d.right() - 134.0, d.bottom() - 56.0, 110.0, 36.0),
        app.t("close"),
        false,
    );
}

fn batch_dialog_rect(w: f32, h: f32) -> Rect {
    let dw = (w - 120.0).min(820.0).max(320.0);
    let dh = (h - 60.0).min(640.0).max(420.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn batch_mode_buttons(
    _app: &App,
    w: f32,
    h: f32,
) -> Vec<(BatchMode, &'static str, &'static str, Rect)> {
    let d = batch_dialog_rect(w, h);
    vec![
        (
            BatchMode::Install,
            "batch-mode:install",
            "batch_install",
            Rect::new(d.x() + 24.0, d.y() + 58.0, 150.0, 36.0),
        ),
        (
            BatchMode::Uninstall,
            "batch-mode:uninstall",
            "batch_uninstall",
            Rect::new(d.x() + 186.0, d.y() + 58.0, 150.0, 36.0),
        ),
    ]
}

fn batch_fields(app: &App, w: f32, h: f32) -> Vec<(&'static str, &'static str, String, Rect)> {
    let d = batch_dialog_rect(w, h);
    let mut fields = vec![
        (
            "batch-apps",
            "batch_apps",
            app.batch_apps.clone(),
            Rect::new(d.x() + 24.0, d.y() + 188.0, d.width() - 48.0, 34.0),
        ),
        (
            "batch-manifest",
            "batch_manifest",
            app.batch_manifest.clone(),
            Rect::new(d.x() + 24.0, d.y() + 246.0, d.width() - 48.0, 34.0),
        ),
        (
            "batch-pubkey",
            "batch_pubkey",
            app.batch_pubkey.clone(),
            Rect::new(d.x() + 24.0, d.y() + 304.0, d.width() - 48.0, 34.0),
        ),
    ];
    if app.batch_mode == BatchMode::Install {
        fields.push((
            "batch-artifacts",
            "batch_artifacts",
            app.batch_artifacts.clone(),
            Rect::new(d.x() + 24.0, d.y() + 362.0, d.width() - 48.0, 34.0),
        ));
    }
    fields
}

fn batch_buttons(w: f32, h: f32) -> (Rect, Rect, Rect, Rect) {
    let d = batch_dialog_rect(w, h);
    let y = d.bottom() - 56.0;
    (
        Rect::new(d.x() + 24.0, y, 130.0, 36.0),
        Rect::new(d.x() + 166.0, y, 200.0, 36.0),
        Rect::new(d.x() + 378.0, y, 190.0, 36.0),
        Rect::new(d.right() - 134.0, y, 110.0, 36.0),
    )
}

fn draw_batch_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let theme = &app.theme;
    let pal = app.a11y.palette(theme.kind);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = batch_dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    // Modal surfaces are opaque in every theme, including Glass.
    p.rounded_rect(d, 16.0, pal.paper);
    p.border(d, 16.0, 1.0, pal.border);
    text.draw(
        p,
        app.t("batch_title"),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        theme.text,
    );
    text.draw_right(
        p,
        app.t("esc_close"),
        d.right() - 24.0,
        d.y() + 42.0,
        12.0,
        theme.text_muted,
    );
    for (mode, _, key, r) in batch_mode_buttons(app, w, h) {
        draw_button(p, text, app, r, app.t(key), app.batch_mode == mode);
    }
    for (i, line) in text
        .wrap(&app.batch_summary(), 12.5, d.width() - 48.0, 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 122.0 + i as f32 * 17.0,
            12.5,
            theme.text_muted,
        );
    }
    for (_, key, value, r) in batch_fields(app, w, h) {
        text.draw(p, app.t(key), r.x(), r.y() - 8.0, 12.0, theme.text_muted);
        p.rounded_rect(r, 6.0, theme.content);
        p.border(r, 6.0, 1.0, theme.border);
        let shown = if value.is_empty() {
            String::new()
        } else {
            text.wrap(&value, 12.5, r.width() - 24.0, 1).join("")
        };
        text.draw(p, &shown, r.x() + 12.0, r.y() + 22.0, 12.5, theme.text);
    }
    if app.batch_mode == BatchMode::Uninstall {
        text.draw(
            p,
            "Artifacts are not used for uninstall; signed manifest fields above are optional.",
            d.x() + 24.0,
            d.y() + 384.0,
            12.5,
            theme.text_muted,
        );
    }
    for (i, line) in text
        .wrap(&app.batch_note, 12.5, d.width() - 48.0, 7)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 432.0 + i as f32 * 17.0,
            12.5,
            theme.text,
        );
    }
    let (plan_btn, execute_btn, recover_btn, close_btn) = batch_buttons(w, h);
    draw_button(p, text, app, plan_btn, app.t("batch_plan"), false);
    let armed = app.batch_pending.as_ref() == Some(&app.batch_pending_snapshot());
    draw_button(p, text, app, execute_btn, app.batch_execute_label(), armed);
    draw_button(
        p,
        text,
        app,
        recover_btn,
        app.t("batch_recover"),
        !app.pending_journals().is_empty(),
    );
    draw_button(p, text, app, close_btn, app.t("close"), false);
}

fn draw_home(app: &App, text: &Text, p: &mut Painter, lay: &Layout, cx: f32, cw: f32) {
    let theme = &app.theme;
    // hero band
    let hero = Rect::new(cx, top_h() + 14.0, cw, 108.0);
    p.rounded_rect_gradient(hero, 10.0, NAVY, NAVY_DEEP);
    draw_crab(p, cx + cw - 74.0, hero.origin.y + 56.0, 54.0, NAVY);
    text.draw(
        p,
        app.t("home_title"),
        cx + 24.0,
        hero.origin.y + 40.0,
        24.0,
        PAPER,
    );
    let sub = app.t("home_sub");
    for (i, line) in text.wrap(sub, 13.5, cw - 190.0, 2).iter().enumerate() {
        text.draw(
            p,
            line,
            cx + 24.0,
            hero.origin.y + 64.0 + i as f32 * 18.0,
            13.5,
            PAPER.with_alpha(190).blend_over(NAVY),
        );
    }
    // cards
    for (id, card, btn) in &lay.cards {
        let Some(entry) = app.catalog.get(id) else {
            continue;
        };
        let state = app.store.state(id);
        let hovered = card.contains(app.hover);
        p.rounded_rect(*card, 10.0, theme.content);
        p.border(
            *card,
            10.0,
            1.0,
            if hovered { theme.accent } else { theme.border },
        );
        // icon tile
        let tile = Rect::new(card.origin.x + 16.0, card.origin.y + 16.0, 48.0, 48.0);
        p.rounded_rect(tile, 10.0, tile_color(entry.category));
        text.draw_center(
            p,
            &monogram(&entry.name),
            tile.origin.x + 24.0,
            tile.origin.y + 31.0,
            17.0,
            Color::WHITE,
        );
        let tx = card.origin.x + 76.0;
        text.draw(p, &entry.name, tx, card.origin.y + 34.0, 15.5, theme.text);
        text.draw(
            p,
            &format!(
                "{} · {} · {}",
                category_label(app.locale, Some(entry.category)),
                entry.version_label(),
                availability_label(app.locale, entry.availability)
            ),
            tx,
            card.origin.y + 54.0,
            12.0,
            theme.text_muted,
        );
        for (i, line) in text
            .wrap(&entry.tagline, 12.5, card.size.width - 32.0, 2)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                card.origin.x + 16.0,
                card.origin.y + 84.0 + i as f32 * 16.0,
                12.5,
                theme.text_muted,
            );
        }
        // footer: chip or progress + action
        if let InstallState::Downloading { progress, .. } = &state {
            draw_progress(
                p,
                theme,
                Rect::new(
                    card.origin.x + 16.0,
                    card.origin.y + card.size.height - 34.0,
                    card.size.width - 140.0,
                    6.0,
                ),
                progress.fraction(),
            );
            text.draw(
                p,
                &format!("{}%", progress.percent()),
                card.origin.x + 16.0,
                card.origin.y + card.size.height - 40.0,
                11.5,
                theme.text_muted,
            );
        } else {
            let accent = matches!(state, InstallState::UpdateAvailable { .. });
            draw_chip(
                p,
                text,
                theme,
                card.origin.x + 16.0,
                card.origin.y + card.size.height - 37.0,
                &state.chip_label(),
                accent,
            );
        }
        let (label, primary) = action_label(app.locale, &state, entry);
        draw_button(p, text, app, *btn, label, primary);
    }
    if lay.cards.is_empty() {
        text.draw(
            p,
            match app.category {
                Some(_) => app.t("no_match_category"),
                None => app.t("no_match"),
            },
            cx + 4.0,
            top_h() + 170.0,
            14.0,
            theme.text_muted,
        );
    }
}

fn draw_list(app: &App, text: &Text, p: &mut Painter, lay: &Layout, cx: f32, cw: f32) {
    let theme = &app.theme;
    let (title, empty) = match app.view {
        View::Updates => (
            app.t("nav_updates"),
            if app.remote_config.is_some() {
                app.t("up_to_date")
            } else {
                app.t("no_remote")
            },
        ),
        _ => (app.t("nav_library"), app.t("nothing_installed")),
    };
    text.draw(p, title, cx, top_h() + 40.0, 22.0, theme.text);
    if let Some(btn) = lay.check_updates {
        draw_button(
            p,
            text,
            app,
            btn,
            if app.checking {
                app.t("checking")
            } else {
                app.t("check_updates")
            },
            true,
        );
    }
    if let Some(btn) = lay.channel_btn {
        draw_button(
            p,
            text,
            app,
            btn,
            &format!("{}: {}", app.t("update_channel"), app.channel.name()),
            false,
        );
    }
    if let Some(btn) = lay.updates_btn {
        draw_button(p, text, app, btn, app.t("updates_plan_open"), false);
    }
    if let Some(btn) = lay.host_btn {
        draw_button(p, text, app, btn, app.t("host_title"), false);
    }
    if let Some(btn) = lay.audit_btn {
        draw_button(p, text, app, btn, app.t("library_detail_open"), false);
    }
    if let Some(btn) = lay.batch_btn {
        draw_button(p, text, app, btn, app.t("batch_open"), false);
    }
    if let Some(btn) = lay.verify_btn {
        draw_button(p, text, app, btn, app.t("verify_library"), true);
    }
    if let Some(btn) = lay.reclaim_btn {
        let label = if app.reclaim_armed {
            app.t("confirm_reclaim").to_string()
        } else {
            match &app.library_audit {
                Some(a) if a.reclaimable_bytes > 0 => {
                    format!("Reclaim {}", format_bytes(a.reclaimable_bytes))
                }
                _ => app.t("reclaim_space").to_string(),
            }
        };
        draw_button(p, text, app, btn, &label, app.reclaim_armed);
    }
    if app.view == View::Library {
        let panel = portability_panel_rect(app, cx, cw);
        p.rounded_rect(panel, 12.0, theme.dialog_card());
        p.border(panel, 12.0, 1.0, theme.border);
        text.draw(
            p,
            "STATE PORTABILITY",
            cx + 16.0,
            panel.origin.y + 20.0,
            10.5,
            theme.text_faint,
        );
        let note = app.portability_note.clone().unwrap_or_else(|| {
            format!(
                "Bundle file: {} (export writes it, import previews it; device id never exported)",
                app.bundle_path().display()
            )
        });
        for (i, line) in text.wrap(&note, 12.5, cw - 32.0, 1).iter().enumerate() {
            text.draw(
                p,
                line,
                cx + 16.0,
                panel.origin.y + 38.0 + i as f32 * 16.0,
                12.5,
                theme.text,
            );
        }
        for (id, btn) in &lay.portability_btns {
            let (label, primary) = match *id {
                "portability-export" => ("Export state", false),
                "portability-import" => ("Import preview", false),
                _ => ("Apply import", app.import_armed),
            };
            draw_button(p, text, app, *btn, label, primary);
        }
        if let Some(audit) = &app.library_audit {
            let panel = Rect::new(cx, top_h() + 58.0, cw, audit_panel_h(app) - 14.0);
            p.rounded_rect(panel, 12.0, theme.dialog_card());
            p.border(panel, 12.0, 1.0, theme.border);
            let accent = if audit.attention_count() > 0 {
                theme.danger
            } else if audit.reclaimable_count() > 0 {
                Color::rgb(0xd9, 0x77, 0x06)
            } else {
                Color::rgb(0x16, 0xa3, 0x4a)
            };
            p.rounded_rect(
                Rect::new(cx, panel.origin.y, 4.0, panel.size.height),
                2.0,
                accent,
            );
            text.draw(
                p,
                app.t("library_audit"),
                cx + 16.0,
                panel.origin.y + 20.0,
                10.5,
                theme.text_faint,
            );
            for (i, line) in text
                .wrap(&audit.summary(), 13.5, cw - 32.0, 2)
                .iter()
                .enumerate()
            {
                text.draw(
                    p,
                    line,
                    cx + 16.0,
                    panel.origin.y + 40.0 + i as f32 * 17.0,
                    13.5,
                    theme.text,
                );
            }
            let mut fy = panel.origin.y + 78.0;
            for finding in audit.findings.iter().take(3) {
                let color = if finding.needs_attention() {
                    theme.danger
                } else {
                    theme.text_muted
                };
                for line in text.wrap(&finding.label(), 12.0, cw - 32.0, 1) {
                    text.draw(p, &line, cx + 16.0, fy, 12.0, color);
                }
                fy += 17.0;
            }
            if audit.findings.len() > 3 {
                text.draw(
                    p,
                    &format!(
                        "… and {} more finding(s) (full list: --audit-library)",
                        audit.findings.len() - 3
                    ),
                    cx + 16.0,
                    fy,
                    12.0,
                    theme.text_faint,
                );
            }
        }
    }
    if lay.cards.is_empty() {
        text.draw(
            p,
            empty,
            cx,
            top_h() + 84.0 + audit_panel_h(app),
            13.5,
            theme.text_muted,
        );
    }
    for (id, card, btn) in &lay.cards {
        let Some(entry) = app.catalog.get(id) else {
            continue;
        };
        let state = app.store.state(id);
        p.rounded_rect(*card, 10.0, theme.content);
        p.border(*card, 10.0, 1.0, theme.border);
        let tile = Rect::new(card.origin.x + 12.0, card.origin.y + 11.0, 44.0, 44.0);
        p.rounded_rect(tile, 9.0, tile_color(entry.category));
        text.draw_center(
            p,
            &monogram(&entry.name),
            tile.origin.x + 22.0,
            tile.origin.y + 28.0,
            15.0,
            Color::WHITE,
        );
        text.draw(
            p,
            &entry.name,
            card.origin.x + 70.0,
            card.origin.y + 28.0,
            15.0,
            theme.text,
        );
        let detail = match &state {
            InstallState::UpdateAvailable {
                installed,
                available,
            } => format!("Installed v{installed}  -  v{available} available"),
            _ => format!(
                "{} · {}",
                state.chip_label(),
                category_label(app.locale, Some(entry.category))
            ),
        };
        text.draw(
            p,
            &detail,
            card.origin.x + 70.0,
            card.origin.y + 48.0,
            12.5,
            theme.text_muted,
        );
        let _ = cw;
        let (label, primary) = action_label(app.locale, &state, entry);
        draw_button(p, text, app, *btn, label, primary);
    }
}

/// Leap-15 GUI wiring: offline-bundle state for one app in
/// the detail facts panel. Only a signature-verified manifest
/// (the gated check path sets `remote_manifest`) can pin
/// bundle artifacts; without one this says so instead of
/// inventing sizes/hashes from the local catalog. Plan only:
/// nothing is downloaded, copied or installed.
fn offline_bundle_detail(app: &App, app_id: &str) -> String {
    let Some(manifest) = &app.remote_manifest else {
        return "needs a signature-verified manifest (run Check for updates first);                 plan only via --offline-bundle"
            .into();
    };
    let installed: Vec<(String, Version)> = app
        .state
        .installed
        .iter()
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let generated_unix =
        generated_at_epoch(&manifest.generated_at).and_then(|t| u64::try_from(t).ok());
    match plan_offline_bundle(
        &[app_id.to_string()],
        &relations_from_manifest(manifest),
        &manifest.entries,
        &installed,
        generated_unix,
        &BundlePolicy::default(),
        now_unix().max(0) as u64,
    ) {
        Ok(plan) if plan.can_proceed() => format!(
            "fresh-machine bundle ready: {} item(s), {} (plan only)",
            plan.items.len(),
            format_bytes(plan.total_bytes)
        ),
        Ok(plan) => match plan.blockers.first() {
            Some(blocker) => format!("blocked: {}", blocker.describe()),
            None => format!("blocked: {}", plan.summary()),
        },
        Err(e) => format!("bundle plan refused: {e}"),
    }
}

/// Leap-19 GUI wiring: signed relations for one app in the
/// detail facts panel — Leap-8 depends/conflicts plus signed
/// ranged relations with kind and range, and whether the
/// single-app install gate currently blocks. Only a
/// signature-verified manifest can state these; without one
/// this says so instead of inventing relations from the
/// local catalog.
fn signed_relations_detail(app: &App, app_id: &str) -> String {
    let Some(manifest) = &app.remote_manifest else {
        return "needs a signature-verified manifest (run Check for updates first)".into();
    };
    let Some(entry) = manifest.entry(app_id) else {
        return "not offered by the verified manifest".into();
    };
    let mut parts: Vec<String> = Vec::new();
    for dep in &entry.depends_on {
        parts.push(match &dep.min_version {
            Some(min) => format!("requires {} v{min}+", dep.app_id),
            None => format!("requires {}", dep.app_id),
        });
    }
    for rel in &entry.range_relations {
        parts.push(rel.label());
    }
    for conflict in &entry.conflicts_with {
        parts.push(format!("conflicts with {conflict}"));
    }
    if parts.is_empty() {
        return "none signed by the publisher".into();
    }
    let installed: Vec<(String, Version)> = app
        .state
        .installed
        .iter()
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let blockers = signed_install_blockers(entry, &installed);
    if blockers.is_empty() {
        format!("{}; install gate clear", parts.join("; "))
    } else {
        format!("{}; blocked: {}", parts.join("; "), blockers[0])
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, lay: &Layout, cx: f32, cw: f32, h: f32) {
    let theme = &app.theme;
    let Some(entry) = app.catalog.get(&app.selected) else {
        return;
    };
    let state = app.store.state(&entry.id);
    if let Some(back) = lay.back {
        draw_button(p, text, app, back, &format!("< {}", app.t("back")), false);
    }
    // header card (opaque even in Glass)
    let header = Rect::new(cx, top_h() + 58.0, cw, 196.0);
    p.rounded_rect(header, 12.0, theme.dialog_card());
    p.border(header, 12.0, 1.0, theme.border);
    let tile = Rect::new(cx + 24.0, header.origin.y + 24.0, 80.0, 80.0);
    p.rounded_rect(tile, 16.0, tile_color(entry.category));
    text.draw_center(
        p,
        &monogram(&entry.name),
        tile.origin.x + 40.0,
        tile.origin.y + 51.0,
        28.0,
        Color::WHITE,
    );
    let tx = cx + 128.0;
    text.draw(p, &entry.name, tx, header.origin.y + 42.0, 24.0, theme.text);
    text.draw(
        p,
        &format!(
            "{} · {} · {} · {}",
            entry.publisher,
            category_label(app.locale, Some(entry.category)),
            entry.version_label(),
            availability_label(app.locale, entry.availability)
        ),
        tx,
        header.origin.y + 66.0,
        13.0,
        theme.text_muted,
    );
    draw_chip(
        p,
        text,
        theme,
        tx,
        header.origin.y + 74.0,
        &state.chip_label(),
        matches!(state, InstallState::UpdateAvailable { .. }),
    );
    if let Some(btn) = lay.detail_action {
        let (label, primary) = action_label(app.locale, &state, entry);
        draw_button(p, text, app, btn, label, primary);
    }
    if state.installed_version().is_some() && !state.is_busy() {
        if let Some(btn) = lay.detail_uninstall {
            draw_button(p, text, app, btn, app.t("uninstall"), false);
        }
    }
    if let Some(btn) = lay.detail_artifact {
        draw_button(p, text, app, btn, app.t("artifact_open"), false);
    }
    if let Some(btn) = lay.detail_wishlist {
        draw_button(p, text, app, btn, app.t("wishlist_open"), false);
    }
    if let Some(btn) = lay.detail_reviews {
        draw_button(p, text, app, btn, app.t("reviews_open"), false);
    }
    if let Some(btn) = lay.detail_queue {
        draw_button(p, text, app, btn, app.t("queue_open"), false);
    }
    if let Some(btn) = lay.detail_storage {
        draw_button(p, text, app, btn, app.t("storage_open"), false);
    }
    if let Some(btn) = lay.detail_gift {
        draw_button(p, text, app, btn, app.t("gift_open"), false);
    }
    if let Some(btn) = lay.detail_sharing {
        draw_button(p, text, app, btn, app.t("sharing_open"), false);
    }
    if let Some(btn) = lay.detail_bundles {
        draw_button(p, text, app, btn, app.t("bundles_open"), false);
    }
    if let Some(btn) = lay.detail_price {
        draw_button(p, text, app, btn, app.t("price_open"), false);
    }
    if let Some(btn) = lay.detail_media {
        draw_button(p, text, app, btn, app.t("detail_open"), false);
    }
    if let Some(btn) = lay.detail_compat {
        draw_button(p, text, app, btn, app.t("compat_open"), false);
    }
    if let Some(btn) = lay.detail_editorial {
        draw_button(p, text, app, btn, app.t("editorial_open"), false);
    }
    if let Some(btn) = lay.detail_parental {
        draw_button(p, text, app, btn, app.t("parental_open"), false);
    }
    if let Some(btn) = lay.detail_preorder {
        draw_button(p, text, app, btn, app.t("preorder_open"), false);
    }
    if let Some(btn) = lay.detail_addons {
        draw_button(p, text, app, btn, app.t("addons_open"), false);
    }
    if let Some(btn) = lay.detail_notes_diff {
        draw_button(p, text, app, btn, app.t("notes_diff_open"), false);
    }
    if let Some(btn) = lay.detail_grants {
        draw_button(p, text, app, btn, app.t("grants_open"), false);
    }
    if let Some(btn) = lay.detail_responses {
        draw_button(p, text, app, btn, app.t("responses_open"), false);
    }
    if let Some(btn) = lay.detail_facets {
        draw_button(p, text, app, btn, app.t("facets_open"), false);
    }
    if let Some(btn) = lay.detail_bundle_depth {
        draw_button(p, text, app, btn, app.t("bundle_depth_open"), false);
    }
    if let Some(btn) = lay.detail_region_pricing {
        draw_button(p, text, app, btn, app.t("region_open"), false);
    }
    if let Some(btn) = lay.detail_subscriptions {
        draw_button(p, text, app, btn, app.t("subs_open"), false);
    }
    if let Some(btn) = lay.detail_family_approvals {
        draw_button(p, text, app, btn, app.t("fam_open"), false);
    }
    if let Some(btn) = lay.detail_update_scheduling {
        draw_button(p, text, app, btn, app.t("upd_sched_open"), false);
    }
    if let Some(btn) = lay.detail_download_history {
        draw_button(p, text, app, btn, app.t("dl_hist_open"), false);
    }
    if let Some(btn) = lay.detail_ratings_histogram {
        draw_button(p, text, app, btn, app.t("ratings_hist_open"), false);
    }
    if let Some(btn) = lay.detail_developer_verification {
        draw_button(p, text, app, btn, app.t("dev_verif_open"), false);
    }
    if let InstallState::Downloading { progress, .. } = &state {
        let elapsed = app.download_secs.get(&entry.id).copied().unwrap_or(0.0);
        draw_progress(
            p,
            theme,
            Rect::new(tx, header.origin.y + 122.0, 320.0, 7.0),
            progress.fraction(),
        );
        text.draw(
            p,
            &progress.label(elapsed),
            tx + 332.0,
            header.origin.y + 129.0,
            12.0,
            theme.text_muted,
        );
    }

    // body: about + facts + release notes. The five detail
    // button rows run 126px past the header card, so the
    // body starts below them instead of under the buttons.
    let mut y = header.origin.y + header.size.height + 264.0;
    text.draw(p, app.t("about"), cx, y, 16.0, theme.text);
    y += 22.0;
    for line in text.wrap(&entry.description, 13.5, cw - 280.0, 4) {
        text.draw(p, &line, cx, y, 13.5, theme.text_muted);
        y += 19.0;
    }
    y += 14.0;
    text.draw(p, app.t("whats_new"), cx, y, 16.0, theme.text);
    y += 22.0;
    if entry.release_notes.is_empty() {
        text.draw(p, app.t("no_release_notes"), cx, y, 13.0, theme.text_faint);
    }
    for note in &entry.release_notes {
        let head = if note.date.is_empty() {
            format!("Version {}", note.version)
        } else {
            format!("Version {} · {}", note.version, note.date)
        };
        text.draw(p, &head, cx, y, 13.5, theme.text);
        y += 19.0;
        for hl in &note.highlights {
            for line in text.wrap(&format!("• {hl}"), 13.0, cw - 300.0, 2) {
                text.draw(p, &line, cx + 8.0, y, 13.0, theme.text_muted);
                y += 18.0;
            }
        }
    }
    // Install/update plan panel: real vs simulated vs blocked,
    // step by step. A manifest entry is only present after the
    // gated check verified its signature, so passing it here is
    // honest; without one the plan reports simulated steps.
    let manifest_entry = app
        .remote_manifest
        .as_ref()
        .and_then(|m| m.entry(&entry.id));
    let plan = build_install_plan_with_space(
        entry,
        &state,
        manifest_entry,
        manifest_entry.is_some(),
        // Real free space of the volume staging/install will use.
        available_space_bytes(&app.home.join("stage")),
    );
    let plan_w = cw - 280.0;
    let mut step_lines: Vec<Vec<String>> = Vec::new();
    // Compact rows: a five-step update plan (incl. disk-space
    // preflight) must fit under About/What's-new at 760px tall;
    // the previous spacing silently dropped the whole panel.
    let mut plan_h = 52.0f32;
    for st in &plan.steps {
        let lines = text.wrap(&st.detail, 12.0, plan_w - 44.0, 2);
        plan_h += 18.0 + lines.len() as f32 * 14.0 + 4.0;
        step_lines.push(lines);
    }
    let plan_rect = Rect::new(cx, y + 12.0, plan_w, plan_h);
    if plan_rect.origin.y + plan_rect.size.height < h - status_h() - 8.0 {
        p.rounded_rect(plan_rect, 12.0, theme.dialog_card());
        p.border(plan_rect, 12.0, 1.0, theme.border);
        p.rounded_rect(
            Rect::new(cx, plan_rect.origin.y, 4.0, plan_h),
            2.0,
            if plan.simulated_only
                || plan
                    .steps
                    .iter()
                    .any(|s| s.status == PlanStepStatus::Blocked)
            {
                Color::rgb(0xd9, 0x77, 0x06)
            } else if plan.can_proceed_real
                || plan.steps.iter().all(|s| s.status == PlanStepStatus::Done)
            {
                Color::rgb(0x16, 0xa3, 0x4a)
            } else {
                theme.accent
            },
        );
        text.draw(
            p,
            app.t("install_plan"),
            cx + 16.0,
            plan_rect.origin.y + 20.0,
            10.5,
            theme.text_faint,
        );
        text.draw(
            p,
            &plan.headline,
            cx + 16.0,
            plan_rect.origin.y + 38.0,
            14.5,
            theme.text,
        );
        let mut py = plan_rect.origin.y + 44.0;
        for (st, lines) in plan.steps.iter().zip(step_lines.iter()) {
            py += 18.0;
            let dot = match st.status {
                PlanStepStatus::Done => Color::rgb(0x16, 0xa3, 0x4a),
                PlanStepStatus::Ready | PlanStepStatus::InProgress => theme.accent,
                PlanStepStatus::Blocked => theme.danger,
                PlanStepStatus::Simulated => Color::rgb(0xd9, 0x77, 0x06),
                PlanStepStatus::Pending => theme.text_faint,
            };
            p.rounded_rect(Rect::new(cx + 16.0, py - 9.0, 9.0, 9.0), 4.5, dot);
            text.draw(p, &st.title, cx + 34.0, py, 13.0, theme.text);
            text.draw_right(p, st.status.label(), cx + plan_w - 16.0, py, 11.5, dot);
            for line in lines {
                py += 14.0;
                text.draw(p, line, cx + 34.0, py, 12.0, theme.text_muted);
            }
            py += 4.0;
        }
    }
    // facts panel
    let facts = Rect::new(
        cx + cw - 252.0,
        header.origin.y + header.size.height + 16.0,
        252.0,
        430.0,
    );
    if facts.origin.y + facts.size.height < h - status_h() {
        p.rounded_rect(facts, 10.0, theme.dialog_card());
        p.border(facts, 10.0, 1.0, theme.border);
        let rows = [
            (app.t("version"), entry.version_label()),
            (app.t("download_size"), entry.size_label()),
            (app.t("license"), entry.license.clone()),
            (app.t("platforms"), entry.platforms.join(", ")),
            ("App ID", entry.id.clone()),
        ];
        let mut fy = facts.origin.y + 28.0;
        for (k, val) in rows {
            text.draw(p, k, facts.origin.x + 16.0, fy, 11.5, theme.text_faint);
            for line in text.wrap(&val, 12.5, 220.0, 2) {
                fy += 16.0;
                text.draw(p, &line, facts.origin.x + 16.0, fy, 12.5, theme.text);
            }
            fy += 24.0;
        }
        // Leap-15: offline-bundle row (verified-manifest
        // pinned or honestly blocked; plan only).
        text.draw(
            p,
            "Offline bundle",
            facts.origin.x + 16.0,
            fy,
            11.5,
            theme.text_faint,
        );
        for line in text.wrap(&offline_bundle_detail(app, &entry.id), 12.5, 220.0, 4) {
            fy += 16.0;
            text.draw(p, &line, facts.origin.x + 16.0, fy, 12.5, theme.text);
        }
        // Leap-19: signed relations row (depends/conflicts/
        // ranged, verified-manifest pinned or honestly
        // unavailable; required ranges gate install).
        fy += 24.0;
        text.draw(
            p,
            "Signed relations",
            facts.origin.x + 16.0,
            fy,
            11.5,
            theme.text_faint,
        );
        for line in text.wrap(&signed_relations_detail(app, &entry.id), 12.5, 220.0, 5) {
            fy += 16.0;
            text.draw(p, &line, facts.origin.x + 16.0, fy, 12.5, theme.text);
        }
    }
}

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    // Registry is rebuilt so clicks work even before first draw
    // (tests) and always match what is painted.
    app.sync_a11y(w, h);
    let pt = Point::new(x, y);
    match app.hits.hit(pt).map(str::to_string) {
        Some(id) => {
            if app.hit_disabled(&id) {
                return;
            }
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        None => {
            // Click outside the modal dialog dismisses it
            // (legacy); consent is discarded, nothing runs.
            if app.batch_dialog {
                app.activate("batch-close");
            } else if app.channel_dialog {
                app.activate("channel-close");
            }
        }
    }
}

// --------------------------------------------------------------------- CLI

const HELP: &str = "\
Crabby Store / Updater (local catalog; remote fetch is real, no
production store server or signing key exists yet)

Usage:
  crabby-store [--theme light|dark|glass] [--locale en|es|fr|de]
  crabby-store --render out.png [--theme light|dark|glass] [--view home|updates|library|detail|channel|rollback|plan|audit|policy|rollout|security|host|artifact|updates-plan|library-detail|batch|wishlist|reviews|queue|storage|gift|sharing|bundles|price|media|compat|editorial|parental|preorder|addons|notes-diff|grants|responses|facets|bundle-depth|region-pricing|subscriptions|update-scheduling|family-approvals|download-history|developer-verification|ratings-histogram]
  crabby-store --once
  crabby-store --check-updates [--installed <app-id>=<version> ...]
  crabby-store --export-state --out <file> [--home <dir>]
  crabby-store --import-state <file> [--policy replace|merge-newer|policy-only]
               [--apply] [--home <dir>]  (preview unless --apply)
  crabby-store --wishlist [--home <dir>]
               (Leap-32 local wishlist grouped by collection;
               read-only, transmits nothing)
  crabby-store --wishlist-toggle <app-id> [--collection <name>]
               [--home <dir>]  (wish/unwish locally)
  crabby-store --reviews [--app-id <id>] [--home <dir>]
               (Leap-33 local ratings/reviews + moderation
               states; read-only, nothing published)
  crabby-store --review-submit <app-id> --author <name>
               --stars <1-5> --title <text> --body <text>
               [--home <dir>]  (lands pending, local only)
  crabby-store --review-moderate <review-id>
               --state pending|approved|flagged|rejected
               [--home <dir>]
  crabby-store --download-queue [--home <dir>]
               (Leap-33 download-queue state; read-only)
  crabby-store --download-queue-apply <action> [--home <dir>]
               (enqueue:<app>:<version>:<bytes>, start[:<app>],
               pause/resume/retry/cancel:<app>,
               progress:<app>:<bytes>, fail:<app>:<reason>,
               verify-ok/verify-bad:<app>; state only, bytes
               move via the verified-manifest path)
  crabby-store --storage [--app-id <id>] [--home <dir>]
               (Leap-34 per-app storage usage by category
               with safe/unsafe clear classification;
               read-only, deletes nothing)
  crabby-store --storage-record <app-id>
               --sizes app=N,cache=N,logs=N,data=N,
               documents=N,downloads=N [--home <dir>]
               (record measured sizes locally)
  crabby-store --storage-clear-plan [--app-id <id>]
               [--confirm] [--home <dir>]
               (two-step clear-cache plan naming exact
               cache/log targets and bytes; plan only,
               deletes nothing)
  crabby-store --storage-measure <app-id> [--home <dir>]
               (live-measure canonical per-app storage
               roots, bounded, symlinks never followed;
               records present categories)
  crabby-store --storage-clear [--app-id <id>]
               [--confirm] [--home <dir>]
               (safe executor: without --confirm prints
               the live-measured dry-run plan and deletes
               nothing; with --confirm clears cache/logs
               contents only, preflighted, symlinks and
               escapes refuse; data/documents/downloads
               and app binaries are never touched)
  crabby-store --gift-validate <code>
               (Leap-34 gift code format + checksum
               check only; code never stored or logged,
               nothing redeemed)
  crabby-store --gift-plan <code> --denomination <label>
               [--home <dir>]  (record a redeem plan,
               masked code only, awaiting a backend)
  crabby-store --gift-plans [--home <dir>]
  crabby-store --sharing [--home <dir>]
               (Leap-35 library/family sharing records:
               owned/shared-out/shared-in/borrowed;
               local only, no family backend)
  crabby-store --sharing-record <app-id>
               --owner <label> --state owned|shared-out|
               shared-in|borrowed|revoked
               [--members Ada,Bo] [--home <dir>]
  crabby-store --sharing-plan <app-id> --member <label>
               [--confirm] [--home <dir>]
               (two-step share plan naming exact app
               and member; --confirm records it locally,
               nobody is invited or granted access)
  crabby-store --bundles [--home <dir>]
               (Leap-35 recorded app bundles + plans;
               local only, no checkout or payment)
  crabby-store --bundle-record <id|title|USD|cents|
               app:cents,app:cents> [--home <dir>]
  crabby-store --bundle-quote <bundle-id>
               [--owned app,app] [--home <dir>]
               (complete-my-bundle quote: owned credit,
               exact missing apps, saving)
  crabby-store --bundle-plan <bundle-id>
               [--owned app,app] [--confirm]
               [--home <dir>]  (two-step; --confirm
               records the plan, buys nothing)
  crabby-store --price-history [--home <dir>]
               (Leap-36 recorded price observations +
               sale alerts; local only, no price feed
               or notification backend, buys nothing)
  crabby-store --price-record <app-id> --currency USD
               --price-cents <n> [--source <label>]
               [--home <dir>]  (record an observation;
               a triggered alert is named)
  crabby-store --price-alert <app-id> --currency USD
               --target-cents <n> [--confirm]
               [--home <dir>]  (two-step sale-alert
               plan; --confirm records it locally,
               nobody is notified)
  crabby-store --app-detail [--app-id <id>] [--home <dir>]
               (Leap-37 recorded media gallery +
               permission/privacy declarations; local
               only, nothing verified/published/granted)
  crabby-store --detail-media <app-id> --kind
               screenshot|video|icon|banner --label <name>
               --alt <text> --width <n> --height <n>
               [--home <dir>]  (record a media item;
               remote URLs refuse, nothing is fetched)
  crabby-store --detail-permission <app-id> --name <name>
               --purpose <text> [--required] [--home <dir>]
  crabby-store --detail-privacy <app-id> --category <name>
               --use collected|shared|not-collected
               [--purpose <text>] [--home <dir>]
  crabby-store --detail-plan <app-id> [--home <dir>]
               (declaration completeness plan with gaps
               named; plan only, records nothing)
  crabby-store --compat [--app-id <id>] [--home <dir>]
               (Leap-38 recorded install size + device
               compatibility; recorded facts only, no
               device probed, nothing downloaded)
  crabby-store --compat-device <spec> [--home <dir>]
               (record device: os|version|arch|ram_mb|
               free_bytes|width|height|touch yes/no)
  crabby-store --compat-require <spec> [--home <dir>]
               (record requirements: app_id|os|
               min_version|arch,arch|download|install|
               min_ram_mb|min_w|min_h|touch yes/no)
  crabby-store --compat-check <app-id> [--home <dir>]
               (exact verdict with blockers named;
               check only, downloads/installs nothing)
  crabby-store --editorial [--home <dir>]
               (Leap-39 recorded editorial collections;
               local only, no store server publishes
               them, nothing featured to anyone else)
  crabby-store --editorial-record <spec> [--home <dir>]
               (record id|title|curator|blurb|apps|
               featured|state; duplicates and unready
               published collections refuse)
  crabby-store --editorial-add <collection-id>
               --app-id <id> [--home <dir>]
               (add an app to a draft collection)
  crabby-store --editorial-transition <collection-id>
               --state draft|published|archived
               [--confirm] [--home <dir>]
               (two-step state change; --confirm
               records it locally, publishes nothing
               to a server)
  crabby-store --editorial-plan <collection-id>
               [--home <dir>] (publish readiness plan)
  crabby-store --parental [--home <dir>]
               (Leap-39 recorded family profiles, age
               ratings and approvals; local gate only,
               no age verification or PIN stored)
  crabby-store --parental-profile <spec> [--home <dir>]
               (record name|max_age|allow_purchases|
               require_approval|blocked,blocked)
  crabby-store --parental-rating <spec> [--home <dir>]
               (record app_id|min_age|categories|
               descriptors|paid)
  crabby-store --parental-check <profile>:<app-id>
               [--home <dir>] (exact gate verdict with
               every blocker named; installs/buys
               nothing)
  crabby-store --parental-request <profile>:<app-id>
               [--home <dir>] (record a pending
               approval request; nobody notified)
  crabby-store --parental-approve <profile>:<app-id>
               --decision approved|denied [--confirm]
               [--home <dir>] (two-step decision;
               --confirm records it, re-deciding
               refuses)
  crabby-store --preorder [--home <dir>]
               (Leap-40 recorded pre-order offers and
               local reservations; nothing charged,
               reserved with a publisher or downloaded)
  crabby-store --preorder-offer <spec> [--home <dir>]
               (record app-id|title|YYYY-MM-DD|
               price-cents|deposit-cents|currency|
               announced|open|closed|released|
               cancelled; deposit over price refuses)
  crabby-store --preorder-reserve <app-id>
               [--edition <name>] [--auto-download]
               [--home <dir>] (reserve an open offer
               locally; duplicate live reservations
               refuse, nothing charged)
  crabby-store --preorder-cancel <app-id> [--home <dir>]
  crabby-store --preorder-plan <app-id>
               --today YYYY-MM-DD [--home <dir>]
               (release readiness + amount due; plan
               only)
  crabby-store --preorder-transition <app-id>
               --state <state> [--confirm]
               [--home <dir>] (two-step local state
               change; illegal transitions refuse)
  crabby-store --addons [--home <dir>]
               (Leap-40 recorded add-on catalog and
               ownership; nothing bought or installed)
  crabby-store --addon-record <spec> [--home <dir>]
               (record id|app-id|title|dlc|content-
               pack|season-pass|theme|soundtrack|
               price-cents|currency|requires-version|
               listed|unlisted|retired)
  crabby-store --addon-own <addon-id>
               --state owned|wishlist|refunded
               [--confirm] [--home <dir>] (two-step
               ownership record; unlisted addons
               cannot become owned)
  crabby-store --addons-quote <app-id> [--home <dir>]
               (complete-the-collection quote with
               exact missing total; quote only)
  crabby-store --addon-plan <addon-id>
               [--installed-version <version>]
               [--home <dir>] (install plan naming the
               exact base-version requirement)
  crabby-store --update-notes-diff [--home <dir>]
               [--notes-app <id> --from-version <v>
               --to-version <v> --old-notes <spec>
               --new-notes <spec>]
               [--notes-record category|text]
               (Leap-41 recorded release-notes diff
               between two versions; note specs are
               category|text;... with category
               feature|fix|security|performance|
               removed|other; backwards versions and
               duplicates refuse; nothing installed)
  crabby-store --sandbox-grants [--home <dir>]
               [--grant-record <spec>]
               [--grants-as-of <day>]
               (Leap-41 recorded per-app sandbox
               grants; spec app-id|permission|scope|
               state|expires-day; illegal transitions
               refuse; local decisions only, no live
               host grant is issued or revoked)
  crabby-store --dev-responses [--home <dir>]
               [--response-record <spec>]
               (Leap-42 recorded developer responses
               to reviews; spec review-id|app-id|
               rating|state|template|text or
               respond:/publish:/edit:/moderate:/
               remove: steps; illegal transitions
               refuse; local only, nothing published)
  crabby-store --search-facets [--home <dir>]
               [--facets-filter <spec>]
               [--facets-record <spec>]
               (Leap-42 recorded catalog search
               filters/facets; filter category|
               free|paid|any|max-price|min-rating|
               platform|max-age; record app-id|
               category|rating-x10|price-cents|
               size-mb|age|platforms; no server
               is searched)
  crabby-store --bundle-depth [--home <dir>]
               [--bundle-depth-record <spec>]
               (Leap-43 recorded bundle updates,
               partial-refund plans and gifting
               plans over complete-my-bundle; spec
               id|title|currency|paid|owned|total|
               state|pending|cents or update:/
               apply-update:/refund:/gift:/
               confirm-gift: steps; illegal
               transitions refuse; local model
               only, no checkout/refund/gift)
  crabby-store --region-pricing [--home <dir>]
               [--region-record <spec>]
               (Leap-43 recorded currency/region
               prices; spec app-id|region|currency|
               price-cents|tax|available|rate-milli
               or availability:app:region:yes/no;
               conversions are estimates labelled
               with the recorded rate source/date;
               no server, nothing charged)
  crabby-store --subscriptions [--home <dir>]
               [--subs-record <spec>]
               (Leap-44 recorded subscriptions;
               spec app-id|plan|period|price-cents|
               currency|state|renew-day|auto-renew|
               seats or pause/resume/cancel/expire/
               renew step; local model only, nothing
               charged, renewed or cancelled)
  crabby-store --update-scheduling [--home <dir>]
               [--upd-sched-record <spec>]
               (Leap-45 recorded per-app update
               windows/metered/battery rules; spec
               app|window|metered|battery-pct|mode|
               next-day or reschedule/mode/window
               step; local model only, nothing
               downloaded or installed)
  crabby-store --family-approvals [--home <dir>]
               [--family-record <spec>]
               (Leap-45 recorded family purchase
               approvals; spec id|profile|app|role|
               state|requested-day|expiry-day|
               price-cents or decide/expire/cancel
               step; local model only, no PIN or
               payment, nothing charged)
  crabby-store --download-history [--home <dir>]
               [--dl-hist-record <spec>]
               (Leap-46 recorded download history;
               spec app|version|day|size-mb|result|verified
               or step; local model only)
  crabby-store --developer-verification [--home <dir>]
               [--dev-verif-record <spec>]
               (Leap-46 recorded developer verification;
               spec check|evidence-label|state|expiry-day|reviewer-role
               or step; local model only)
  crabby-store --ratings-histogram [--home <dir>]
               [--ratings-hist-record <spec>]
               (Leap-47 recorded ratings histogram;
               spec app|one|two|three|four|five|state
               or state: step; local model only)
  crabby-store --history [--home <dir>] [--app-id <id>]
               (local activity journal: recorded installs,
               updates, rollbacks, uninstalls and policy
               changes from the persisted state; read-only)
  crabby-store --recover-installs [--home <dir>]
               (Leap-16: reconcile a pending install-transaction
               journal after an interrupted install: roll forward
               when the artifact verifies, roll back when it does
               not, refuse on a malformed journal or third version)
  crabby-store --audit-library [--home <dir>] [--reclaim]
               [--manifest-file <signed manifest> --pubkey <64 hex>]
               (re-hash installed/staged artifacts, classify vs
               persisted state; --reclaim removes superseded/
               orphan/redundant/unusable artifacts only; exits
               nonzero when a current install needs attention)
  crabby-store --plan-updates [--policy-file <policy.txt>]
               [--pending <app:from:to:bytes:security:released[:attempts[:last-attempt]]> ...]
               [--now <epoch>] [--utc-offset-minutes <n>]
               [--metered] [--on-battery] [--battery-pct <0-100>]
               [--charging] [--user-active] [--free-disk-bytes <n>]
               [--probe-host]
               [--throughput-bps <n>]
               (Leap-5: when accepted updates should run under
               the scheduling policy + stated device conditions;
               plan only, downloads and installs nothing;
               --probe-host seeds conditions from real sysfs
               battery/AC/link facts, explicit flags override)
  crabby-store --updates-report --manifest-file <signed manifest>
               --pubkey <64 hex> [--installed <app-id>=<version> ...]
               (Leap-30 aggregated update plan: security/revoked
               first, held offers named with reasons,
               download/delta totals; plan only)
  crabby-store --host-conditions
               (Leap-7: print probed host device conditions
               with observed sources and named unknowns)
  crabby-store --resolve-install --request <app-id> ...
               [--depends <app>:<dependency>[@<min-version>] ...]
               [--conflicts <app>:<other-app> ...]
               [--range-depends <app>:<dependency>:<required|recommended|optional>:<range> ...]
               [--opt-in <app-id> ...] [--no-recommended]
               [--budget-bytes <n>]
               [--manifest-file <signed manifest> --pubkey <64 hex>]
               [--installed <app-id>=<version> ...]
               [--free-disk-bytes <n>]
               (dependency/conflict resolution plan,
               dependencies first; offered versions and
               signed depends/conflicts lines only from the
               signature-verified manifest (Leap-8),
               --depends/--conflicts may add or tighten but
               never weaken signed relations; Leap-20 signed
               ranged relations also apply: required ranges
               pull/block, recommended included when clean
               (skipped named), optional only with --opt-in,
               --budget-bytes drops optional then
               recommended; plan only, exits nonzero when
               blocked)
  crabby-store --uninstall-plan --request <app-id> ...
               [--cascade-dependents] [--remove-orphans]
               [--depends <app>:<dependency>[@<min-version>] ...]
               [--range-depends <app>:<dependency>:<kind>:<range> ...]
               [--manifest-file <signed manifest> --pubkey <64 hex>]
               [--installed <app-id>=<version> ...]
               (Leap-22 dependency-aware removal plan,
               dependents first; installed dependents block
               unless --cascade-dependents, orphaned
               dependencies are named and only removed with
               --remove-orphans, recommended/optional losses
               warn; signed relations from the verified
               manifest always apply; plan only, exits
               nonzero when blocked)
  crabby-store --uninstall-execute --request <app-id> ...
               [--cascade-dependents] [--remove-orphans]
               [--depends ...] [--range-depends ...]
               [--manifest-file <signed manifest> --pubkey <64 hex>]
               [--home <dir>]
               (Leap-23: execute the batch on disk —
               journaled, dependents first, artifacts +
               records removed, state saved once; unknown
               files/symlinks refuse the whole batch;
               superseded/staged copies kept for library
               reclaim)
  crabby-store --recover-uninstalls [--home <dir>]
               (roll a pending uninstall journal forward;
               refuses, journal kept, on version drift)
  crabby-store --install-batch-execute --request <app-id> ...
               --manifest-file <signed manifest> --pubkey <64 hex>
               --artifact <app-id>=<local-file> ...
               [--depends ...] [--range-depends ...]
               [--opt-in <app-id> ...] [--no-recommended]
               [--budget-bytes <n>] [--home <dir>]
               (Leap-24: execute the unified resolution batch
               on disk from local artifact files — whole batch
               preflighted against the signed entries, journaled,
               dependencies first, state saved once; a bad or
               missing artifact refuses everything)
  crabby-store --recover-install-batch [--home <dir>]
               (roll a pending install batch journal forward
               when every artifact landed verified, otherwise
               roll the unrecorded items back; refuses, journal
               kept, on version drift)
  crabby-store --offline-bundle --request <app-id> ...
               --manifest-file <signed manifest> --pubkey <64 hex>
               [--depends <app>:<dependency>[@<min-version>] ...]
               [--conflicts <app>:<other-app> ...]
               [--installed <app-id>=<version> ...]
               [--purpose fresh|update] [--volume-bytes <n>]
               [--range-depends <app>:<dependency>:<kind>:<range> ...]
               [--opt-in <app-id> ...] [--no-recommended]
               [--budget-bytes <n>]
               [--max-manifest-age-days <n>]
               [--target-free-bytes <n>] [--now <epoch>]
               [--present <app>:<version>:<bytes>:<sha256hex> ...]
               (Leap-15 wiring of the Leap-14 offline bundle
               planner: dependency-closed, size+SHA-256-pinned
               artifacts in install order, sequential volume
               packing, manifest freshness budget; signed
               manifest required, plan only, exits nonzero
               when blocked. With --present rows the receiving
               side is checked instead: exact-match contents
               verification, extra/missing/mismatched named)
  crabby-store --check-remote <https-url> --pubkey <64 hex> [--installed <app-id>=<version> ...]
  crabby-store --check-manifest <path> --pubkey <64 hex>
  crabby-store --download <app-id> (--manifest-url <https-url> | --manifest-file <path>)
               --pubkey <64 hex> --stage-dir <dir> [--base-dir <dir>] [--install-dir <dir>]
  crabby-store --install-staged <app-id> --version <v> --stage-dir <dir> --install-dir <dir>
               --manifest-file <signed manifest> --pubkey <64 hex>
  crabby-store --write-test-manifest <path>          (test key only)
  crabby-store --generate-signing-key <seed-file>    (offline; refuses overwrite)
  crabby-store --pubkey-from-seed-file <seed-file>
  crabby-store --key-fingerprint --pubkey <64 hex>   (ceremony read-back)
  crabby-store --sign-manifest <unsigned.txt> --seed-file <f> --out <signed.txt>
  crabby-store --make-delta <base-file> <target-file> --out <delta.crabdlt>
               [--app-id <id> --from-version <v> --delta-url <url>]
  crabby-store --apply-delta <base-file> <delta.crabdlt> --out <target-file>
  crabby-store --check-remote <url> --pubkey <hex> --cache-dir <dir>
               (anti-rollback gate + offline catalog cache)
  crabby-store --download <app-id> ... --base-file <installed-artifact>
               (signed delta when the manifest carries one)

Keyboard: Tab/Shift+Tab move through every control with a
visible focus ring, arrows move within the nav, app list and
channel groups (selection follows focus; Enter opens the
focused app), Alt+F/B/C/U activate Search/Back/Check for
updates/Update channel, Ctrl+F focuses search, Enter or Space
activates the focused control, Esc closes the dialog, leaves
details or clears search. Controls publish names/roles to the
AT-SPI bridge on Unix (CRABBY_A11Y_DISABLE=1 opts out); not yet
verified with a real screen reader.

--download/--install-staged/--check-remote accept --channel
<name> to gate the manifest channel, and refuse manifests past
their publisher expiry.
Remote manifest/artifact URLs must be https (plain http is
loopback-only for local fixtures). Manifests are Ed25519-verified
against the given/pinned key; artifacts are SHA-256-verified
against the signed manifest before staging. Staging/install never
executes an installer. No purchases, no telemetry.
";

/// TEST-ONLY seed for `--write-test-manifest`. A production release
/// key does not exist yet; when it does, its seed stays offline and
/// only the public half gets pinned in the binary.
const TEST_SEED: [u8; 32] = [7u8; 32];

fn demo_manifest() -> Manifest {
    let artifact = b"crabbyfiles-0.1.4-demo-artifact";
    Manifest {
        channel: "stable".into(),
        generated_at: "2026-12-15T00:00:00Z".into(),
        expires_at: None,
        rollout_percent: None,
        entries: vec![ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: Version::parse("0.1.4").unwrap(),
            size_bytes: artifact.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(artifact)),
            url: "artifacts/crabbyfiles-0.1.4-demo.zip".into(),
            release_notes: "Demo entry from the test manifest".into(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }],
    }
}

fn print_once() {
    let app = App::new(suite::theme_for(ThemeKind::Light));
    println!("Crabby Store - {}", app.catalog.source_label);
    println!(
        "{}",
        if app.persisted {
            "Installed state: loaded from the persisted store state file"
        } else if app.state_blocked {
            "Installed state: state file malformed (not overwritten); no installed apps claimed"
        } else {
            "Installed state: preview seed only (no persisted state file yet)"
        }
    );
    for entry in &app.catalog.apps {
        let state = app.store.state(&entry.id);
        println!(
            "{:<24} {:<10} {:<18} {}",
            entry.name,
            entry.version_label(),
            state.chip_label(),
            entry.tagline
        );
    }
    println!("Free (MIT) - no purchases - no telemetry - downloads simulated in GUI until a verified remote manifest is configured");
}

// ------------------------------------------------------------- remote CLI

fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn installed_set(args: &[String]) -> Result<Vec<(String, Version)>, String> {
    // Real persisted installs only; the GUI preview seed is never
    // presented to the update checker as an installed set.
    let mut installed: Vec<(String, Version)> = match load_state(&store_home())? {
        Some(state) => state.installed.into_iter().collect(),
        None => Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--installed" {
            let spec = args
                .get(i + 1)
                .ok_or("--installed needs <app-id>=<version>")?;
            let (id, version) = spec
                .split_once('=')
                .ok_or("--installed needs <app-id>=<version>")?;
            if id.is_empty()
                || id.chars().count() > 128
                || id.chars().any(|c| c.is_control() || is_format_char(c))
            {
                return Err(format!("bad app id in {spec:?}"));
            }
            let version = Version::parse(version)
                .filter(|v| v.raw == version)
                .ok_or_else(|| format!("bad version in {spec:?}"))?;
            installed.retain(|(existing, _)| existing != id);
            installed.push((id.to_string(), version));
            i += 1;
        }
        i += 1;
    }
    Ok(installed)
}

fn cli_pubkey(args: &[String]) -> Result<[u8; 32], String> {
    let hex = arg_value(args, "--pubkey").ok_or("--pubkey <64 hex> is required")?;
    let key = parse_pubkey_hex(hex).map_err(|e| e.to_string())?;
    // Once a production key is pinned, a user-typed key that
    // disagrees is refused: the pin is the trust anchor.
    if let Some(pinned) = STORE_PUBLIC_KEY {
        if pinned != key {
            return Err("given --pubkey disagrees with the pinned store key; refusing".into());
        }
    }
    Ok(key)
}

/// Refuse a manifest past its publisher expiry (or future-dated)
/// for CLI download/install/check paths, matching the GUI/agent
/// gates. Stale-but-unexpired is labeled by the caller, not refused:
/// explicit local distribution may legitimately be old.
fn cli_manifest_freshness(manifest: &Manifest) -> Result<ManifestFreshness, String> {
    let freshness = assess_manifest_freshness(manifest, now_unix(), None, i64::MAX / 2);
    match freshness {
        ManifestFreshness::Expired { .. } | ManifestFreshness::FromFuture { .. } => {
            Err(format!("manifest refused: {}", freshness.label()))
        }
        _ => Ok(freshness),
    }
}

/// Optional `--channel <name>`: when given, the manifest channel
/// must be accepted on that device channel (GUI rules).
fn cli_channel_gate(args: &[String], manifest: &Manifest) -> Result<(), String> {
    if let Some(name) = arg_value(args, "--channel") {
        let device = Channel::parse(name);
        if device.name() != name.to_ascii_lowercase()
            || name.is_empty()
            || name.chars().any(|c| c.is_control() || is_format_char(c))
        {
            return Err(format!("bad --channel {name:?}"));
        }
        if !device.accepts(&Channel::parse(&manifest.channel)) {
            return Err(format!(
                "manifest is for the {} channel; --channel {name} does not accept it",
                manifest.channel
            ));
        }
    }
    Ok(())
}

fn read_bounded(path: &str, max: u64, what: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {what} {path}: {e}"))?;
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {what} {path}: {e}"))?;
    if buf.len() as u64 > max {
        return Err(format!("{what} {path} exceeds {max} byte cap"));
    }
    Ok(buf)
}

fn same_path(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn print_offers(offers: &[UpdateOffer]) {
    if offers.is_empty() {
        println!("no updates for installed apps");
    }
    for o in offers {
        let delta_note = match o.delta_size_bytes {
            Some(n) => format!(
                " [delta {} saves {}]",
                format_bytes(n),
                format_bytes(o.savings_bytes())
            ),
            None => String::new(),
        };
        let revoked_note = match &o.installed_revocation {
            Some(reason) => {
                format!(" [installed build revoked by publisher: {reason}; update required]")
            }
            None => String::new(),
        };
        let floor_note = if o.below_security_floor() {
            format!(
                " [security update required: installed build is below the v{} floor]",
                o.security_floor.as_ref().expect("below floor")
            )
        } else {
            String::new()
        };
        println!(
            "update: {} v{} -> v{} ({}) {}{}{}{}",
            o.app_id,
            o.installed,
            o.available,
            format_bytes(o.download_size_bytes()),
            o.release_notes,
            delta_note,
            floor_note,
            revoked_note
        );
    }
}

/// Name installed builds the verified manifest yanks, even
/// when no replacement is offered (the emergency-yank case
/// `print_offers` alone would stay silent about).
fn print_revoked_warnings(installed: &[(String, Version)], manifest: &Manifest) {
    for r in revoked_installed(installed, manifest) {
        match &r.replacement {
            Some(v) => println!(
                "revoked: {} v{} was revoked by the publisher ({}); update to v{v}",
                r.app_id, r.installed, r.reason
            ),
            None => println!(
                "revoked: {} v{} was revoked by the publisher ({}); no replacement offered yet, roll back or stop using it",
                r.app_id, r.installed, r.reason
            ),
        }
    }
}

fn read_seed_file(path: &str) -> Result<[u8; 32], String> {
    let bytes = read_bounded(path, 4096, "seed file")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "seed file must contain exactly 64 hex chars".to_string())?;
    parse_pubkey_hex(text.trim())
        .map_err(|_| "seed file must contain exactly 64 hex chars".to_string())
}

/// CLI version fields are canonical only: `Version::parse`
/// leniently trims and strips a leading `v`, which would record
/// a second spelling of the version (proof107, as --installed
/// already required).
fn canonical_version(text: &str) -> Option<Version> {
    Version::parse(text).filter(|v| v.raw == text)
}

/// `--pending app:from:to:bytes:security:released[:attempts[:last-attempt]]`
/// for `--plan-updates`. Versions are semver (no colons), so a
/// plain split is unambiguous; every field is validated.
fn parse_pending_spec(spec: &str) -> Result<PendingUpdate, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(6..=8).contains(&parts.len())
        || parts[0].is_empty()
        || parts[0].chars().count() > 128
        || parts[0]
            .chars()
            .any(|c| c.is_control() || is_format_char(c))
    {
        return Err(format!(
            "bad --pending {spec:?} (want app:from:to:bytes:security:released[:attempts[:last-attempt]])"
        ));
    }
    let bad = |what: &str| format!("bad {what} in --pending {spec:?}");
    Ok(PendingUpdate {
        app_id: parts[0].to_string(),
        from_version: canonical_version(parts[1]).ok_or_else(|| bad("from version"))?,
        to_version: canonical_version(parts[2]).ok_or_else(|| bad("to version"))?,
        download_bytes: parse_canonical_u64(parts[3]).ok_or_else(|| bad("byte count"))?,
        security: match parts[4] {
            "1" | "true" | "security" => true,
            "0" | "false" | "normal" => false,
            _ => return Err(bad("security flag (0/1)")),
        },
        released_unix: parse_canonical_i64(parts[5]).ok_or_else(|| bad("released epoch"))?,
        attempts: match parts.get(6) {
            Some(v) => u32::try_from(parse_canonical_u64(v).ok_or_else(|| bad("attempts"))?)
                .map_err(|_| bad("attempts"))?,
            None => 0,
        },
        last_attempt_unix: match parts.get(7) {
            Some(v) => Some(parse_canonical_i64(v).ok_or_else(|| bad("last-attempt epoch"))?),
            None => None,
        },
    })
}

/// Human lines for a `--plan-updates` queue plan.
fn format_queue_plan(policy: &AutoUpdatePolicy, plan: &QueuePlan) -> Vec<String> {
    let mut lines = vec![format!(
        "update schedule plan (mode {}): {} install, {} download-only, {} deferred, {} planned byte(s){}",
        policy.mode.code(),
        plan.install_count,
        plan.download_count,
        plan.deferred_count,
        plan.planned_download_bytes,
        plan.estimated_seconds
            .map(|s| format!(", ~{s}s at stated throughput"))
            .unwrap_or_default()
    )];
    for d in &plan.decisions {
        let action = match d.action {
            UpdateAction::InstallNow => "install-now".to_string(),
            UpdateAction::DownloadOnly => "download-only".to_string(),
            UpdateAction::Defer(reason) => format!("defer:{}", reason.code()),
        };
        lines.push(format!(
            "plan: {} {}{}",
            d.app_id,
            action,
            d.retry_after_unix
                .map(|t| format!(" retry-after={t}"))
                .unwrap_or_default()
        ));
    }
    lines.push("plan only: nothing was downloaded or installed".to_string());
    lines
}

/// `--depends app:dep[@min]` / `--conflicts app:other` specs
/// for `--resolve-install`, merged into one relations row per
/// app (the planner refuses duplicate rows). Ids cannot carry
/// `:` or `@`, so the split is unambiguous; every field is
/// validated and over-large input is refused by the planner's
/// own caps at the call site.
fn parse_relation_specs(args: &[String]) -> Result<Vec<AppRelations>, String> {
    fn id_ok(id: &str) -> bool {
        !id.is_empty()
            && id.chars().count() <= 128
            && !id.chars().any(|c| c.is_control() || is_format_char(c))
    }
    let mut rows: Vec<AppRelations> = Vec::new();
    let row_for = |rows: &mut Vec<AppRelations>, app: &str| -> usize {
        match rows.iter().position(|r| r.app_id == app) {
            Some(i) => i,
            None => {
                rows.push(AppRelations {
                    app_id: app.to_string(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                });
                rows.len() - 1
            }
        }
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--depends" => {
                let spec = args
                    .get(i + 1)
                    .ok_or("--depends needs <app>:<dependency>[@<min>]")?;
                let (app, rest) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("bad --depends {spec:?} (want app:dependency[@min])"))?;
                let (dep, min) = match rest.split_once('@') {
                    Some((d, m)) => (
                        d,
                        Some(
                            canonical_version(m)
                                .ok_or_else(|| format!("bad min version in --depends {spec:?}"))?,
                        ),
                    ),
                    None => (rest, None),
                };
                if !id_ok(app) || !id_ok(dep) {
                    return Err(format!("bad app id in --depends {spec:?}"));
                }
                let idx = row_for(&mut rows, app);
                rows[idx].depends_on.push(Dependency {
                    app_id: dep.to_string(),
                    min_version: min,
                });
                i += 1;
            }
            "--conflicts" => {
                let spec = args
                    .get(i + 1)
                    .ok_or("--conflicts needs <app>:<other-app>")?;
                let (app, other) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("bad --conflicts {spec:?} (want app:other-app)"))?;
                if !id_ok(app) || !id_ok(other) || other.contains([':', '@']) {
                    return Err(format!("bad app id in --conflicts {spec:?}"));
                }
                let idx = row_for(&mut rows, app);
                rows[idx].conflicts_with.push(other.to_string());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(rows)
}

/// Leap-20 `--range-depends app:dep:kind:range` specs plus
/// the optional-inclusion policy flags shared by
/// `--resolve-install` and `--offline-bundle`. The range is
/// the rest of the spec (it may carry spaces/`||`, never a
/// leading `:`); it is validated by parsing here so a typo
/// fails before any planning.
fn parse_ranged_specs(args: &[String]) -> Result<(Vec<RangedRelation>, OptionalPolicy), String> {
    fn id_ok(id: &str) -> bool {
        !id.is_empty()
            && id.chars().count() <= 128
            && !id.chars().any(|c| c.is_control() || is_format_char(c))
    }
    let mut ranged: Vec<RangedRelation> = Vec::new();
    let mut policy = OptionalPolicy::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--range-depends" => {
                let spec = args
                    .get(i + 1)
                    .ok_or("--range-depends needs <app>:<dependency>:<kind>:<range>")?;
                let mut parts = spec.splitn(4, ':');
                let (app, dep, kind, range) = (
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                );
                let kind = RelationKind::from_token(kind).ok_or_else(|| {
                    format!(
                        "bad kind in --range-depends {spec:?} (want required|recommended|optional)"
                    )
                })?;
                if !id_ok(app) || !id_ok(dep) || VersionRange::parse(range).is_none() {
                    return Err(format!(
                        "bad --range-depends {spec:?} (want app:dependency:kind:range, e.g. app:lib:required:^1.0.0)"
                    ));
                }
                ranged.push(RangedRelation {
                    app_id: app.to_string(),
                    dependency: dep.to_string(),
                    kind,
                    range: range.to_string(),
                });
                i += 1;
            }
            "--opt-in" => {
                let id = args.get(i + 1).ok_or("--opt-in needs an app id")?;
                if !id_ok(id) {
                    return Err(format!("bad --opt-in app id {id:?}"));
                }
                policy.opt_in.insert(id.clone());
                i += 1;
            }
            "--no-recommended" => policy.include_recommended = false,
            "--budget-bytes" => {
                let v = args.get(i + 1).ok_or("--budget-bytes needs a byte count")?;
                policy.max_download_bytes = Some(
                    parse_canonical_u64(v)
                        .ok_or_else(|| format!("--budget-bytes needs a byte count, got {v:?}"))?,
                );
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    Ok((ranged, policy))
}

/// Skipped recommended/optional lines for a full plan.
fn format_skipped(skipped: &[SkippedApp]) -> Vec<String> {
    skipped
        .iter()
        .map(|s| format!("skipped: {} {} ({})", s.kind.label(), s.app_id, s.reason))
        .collect()
}

/// Human lines for a `--resolve-install` plan.
fn format_resolution_plan(plan: &ResolutionPlan, free_disk_bytes: Option<u64>) -> Vec<String> {
    let mut lines = Vec::new();
    for app in &plan.ordered {
        lines.push(format!(
            "resolve: {} {} v{} ({} download byte(s); {})",
            app.app_id,
            app.action.label(),
            app.version,
            app.download_bytes,
            app.reason
        ));
    }
    for blocker in &plan.blockers {
        lines.push(format!("blocked: {blocker}"));
    }
    lines.push(format!(
        "resolution plan: {}; space: {}",
        plan.summary(),
        plan.space_verdict(free_disk_bytes).detail()
    ));
    lines.push("plan only: nothing was downloaded, installed or removed".to_string());
    lines
}

/// `--present app:version:bytes:sha256hex` for
/// `--offline-bundle` receiving-side verification. App ids and
/// versions carry no `:`, so the split is unambiguous; the
/// hash must be exactly 64 hex chars.
fn parse_present_spec(spec: &str) -> Result<PresentArtifact, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4
        || parts[0].is_empty()
        || parts[0].chars().count() > 128
        || parts[0]
            .chars()
            .any(|c| c.is_control() || is_format_char(c))
        || canonical_version(parts[1]).is_none()
        || parts[3].len() != 64
        || !parts[3]
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err(format!(
            "bad --present {spec:?} (want app:version:bytes:sha256hex)"
        ));
    }
    Ok(PresentArtifact {
        app_id: parts[0].to_string(),
        version: parts[1].to_string(),
        size_bytes: parse_canonical_u64(parts[2])
            .ok_or_else(|| format!("bad byte count in --present {spec:?}"))?,
        sha256_hex: parts[3].to_string(),
    })
}

/// Human lines for an `--offline-bundle` plan: install order
/// with pinned hashes, volume packing, blockers, warnings.
fn format_offline_bundle(plan: &OfflineBundlePlan) -> Vec<String> {
    let mut lines = Vec::new();
    for item in &plan.items {
        lines.push(format!(
            "bundle: #{} {} v{} ({} byte(s), sha256 {}, volume {})",
            item.install_order + 1,
            item.app_id,
            item.version,
            item.size_bytes,
            item.sha256_hex,
            item.volume
        ));
    }
    for volume in &plan.volumes {
        lines.push(format!(
            "volume {}: {} item(s), {} byte(s) used{}",
            volume.index,
            volume.item_count,
            volume.used_bytes,
            volume
                .capacity_bytes
                .map(|c| format!(" of {c}"))
                .unwrap_or_default()
        ));
    }
    for warning in &plan.warnings {
        lines.push(format!("warning: {warning}"));
    }
    for blocker in &plan.blockers {
        lines.push(format!("blocked: {}", blocker.describe()));
    }
    lines.push(format!(
        "offline bundle plan: {}; target peak {} byte(s)",
        plan.summary(),
        plan.target_peak_bytes
    ));
    lines.push("plan only: nothing was downloaded, copied or installed".to_string());
    lines
}

/// Handle the non-GUI commands. Returns Some(exit code) when the
/// invocation was a CLI command, None to continue into the GUI.
fn run_cli(args: &[String]) -> Option<i32> {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let result: Result<(), String> = (|| {
        // Single-value flags given twice are ambiguous; refuse
        // instead of silently taking the first (--installed is
        // the documented repeatable exception).
        for flag in [
            "--pubkey",
            "--stage-dir",
            "--install-dir",
            "--manifest-url",
            "--manifest-file",
            "--base-dir",
            "--base-file",
            "--from-version",
            "--seed-file",
            "--out",
            "--home",
            "--cache-dir",
            "--channel",
            "--version",
            "--delta-url",
            "--app-id",
            "--policy-file",
            "--now",
            "--utc-offset-minutes",
            "--battery-pct",
            "--free-disk-bytes",
            "--throughput-bps",
            "--volume-bytes",
            "--purpose",
            "--max-manifest-age-days",
            "--target-free-bytes",
            "--budget-bytes",
        ] {
            if args.iter().filter(|a| *a == flag).count() > 1 {
                return Err(format!("{flag} given more than once"));
            }
        }
        // Bundle-only flags without --offline-bundle would be
        // silently ignored on the way into the GUI; refuse.
        if !has("--offline-bundle") {
            for flag in [
                "--present",
                "--volume-bytes",
                // Leap-37: --purpose also serves the app
                // detail declaration recorders.
                if has("--detail-permission") || has("--detail-privacy") {
                    "--purpose-with-detail"
                } else {
                    "--purpose"
                },
                "--max-manifest-age-days",
                "--target-free-bytes",
            ] {
                if has(flag) {
                    return Err(format!("{flag} needs --offline-bundle"));
                }
            }
        }
        if has("--offline-bundle") {
            // Leap-15 wiring of the Leap-14 offline bundle
            // planner. Unlike --resolve-install a signed
            // manifest is required: bundle artifacts are pinned
            // by size+SHA-256 from it, and planning a bundle
            // around unknown bytes is exactly what the planner
            // refuses. Signed relations always apply; caller
            // relations may only add/tighten. Plan only; with
            // --present rows, receiving-side exact-match
            // contents verification instead.
            let mut requested: Vec<String> = Vec::new();
            let mut present: Vec<PresentArtifact> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--request" => {
                        let id = args.get(i + 1).ok_or("--request needs an app id")?;
                        if id.is_empty()
                            || id.chars().count() > 128
                            || id.starts_with('-')
                            || id.chars().any(|c| c.is_control() || is_format_char(c))
                        {
                            return Err(format!("bad --request app id {id:?}"));
                        }
                        requested.push(id.clone());
                        i += 1;
                    }
                    "--present" => {
                        let spec = args.get(i + 1).ok_or("--present needs a spec")?;
                        present.push(parse_present_spec(spec)?);
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if requested.is_empty() {
                return Err("--offline-bundle needs at least one --request <app-id>".into());
            }
            if requested.len() > MAX_BUNDLE_ITEMS || present.len() > MAX_BUNDLE_ITEMS {
                return Err(format!("over the {MAX_BUNDLE_ITEMS}-item bundle cap"));
            }
            let manifest_path = arg_value(args, "--manifest-file").ok_or(
                "--offline-bundle needs --manifest-file <signed manifest> --pubkey <64 hex>: bundle artifacts are pinned from the verified manifest",
            )?;
            let manifest =
                load_signed_manifest_file(std::path::Path::new(manifest_path), &cli_pubkey(args)?)
                    .map_err(|e| e.to_string())?;
            cli_manifest_freshness(&manifest)?;
            cli_channel_gate(args, &manifest)?;
            let caller_relations = parse_relation_specs(args)?;
            let relations = merge_relations(&relations_from_manifest(&manifest), &caller_relations);
            let (caller_ranged, optional_policy) = parse_ranged_specs(args)?;
            let ranged =
                merge_ranged_relations(&ranged_relations_from_manifest(&manifest), &caller_ranged);
            let parse_u64 = |flag: &str| -> Result<Option<u64>, String> {
                match arg_value(args, flag) {
                    Some(v) => parse_canonical_u64(v)
                        .map(Some)
                        .ok_or_else(|| format!("{flag} needs a byte count, got {v:?}")),
                    None => Ok(None),
                }
            };
            let mut policy = BundlePolicy::default();
            policy.volume_capacity_bytes = parse_u64("--volume-bytes")?;
            policy.target_free_bytes = parse_u64("--target-free-bytes")?;
            if let Some(days) = arg_value(args, "--max-manifest-age-days") {
                policy.max_manifest_age_days =
                    u32::try_from(parse_canonical_u64(days).ok_or_else(|| {
                        format!("--max-manifest-age-days needs a day count, got {days:?}")
                    })?)
                    .map_err(|_| {
                        format!("--max-manifest-age-days needs a day count, got {days:?}")
                    })?;
            }
            match arg_value(args, "--purpose") {
                None | Some("fresh") => policy.purpose = BundlePurpose::FreshMachine,
                Some("update") => policy.purpose = BundlePurpose::UpdateThisMachine,
                Some(other) => {
                    return Err(format!("bad --purpose {other:?} (want fresh|update)"));
                }
            }
            let now = match arg_value(args, "--now") {
                Some(v) => parse_canonical_i64(v)
                    .ok_or_else(|| format!("--now needs epoch seconds, got {v:?}"))?,
                None => now_unix(),
            };
            let generated_unix =
                generated_at_epoch(&manifest.generated_at).and_then(|t| u64::try_from(t).ok());
            let plan = plan_offline_bundle_ranged(
                &requested,
                &relations,
                &ranged,
                &manifest.entries,
                &installed_set(args)?,
                generated_unix,
                &policy,
                &optional_policy,
                now.max(0) as u64,
            )?;
            for line in format_offline_bundle(&plan) {
                println!("{line}");
            }
            if !plan.can_proceed() {
                return Err(format!("offline bundle blocked: {}", plan.summary()));
            }
            if !present.is_empty() || has("--present") {
                let report = verify_bundle_contents(&plan, &present)?;
                println!("{}", report.summary());
                for app in &report.missing {
                    println!("missing: {app}");
                }
                for app in &report.extra {
                    println!("extra (not in plan, never ignored): {app}");
                }
                for detail in &report.mismatched {
                    println!("mismatched: {detail}");
                }
                for app in &report.duplicates {
                    println!("duplicate: {app}");
                }
                if !report.complete {
                    return Err("bundle contents do not exactly match the plan".into());
                }
            }
            return Ok(());
        }
        if has("--uninstall-plan") || has("--uninstall-execute") {
            // Leap-22: dependency-aware removal plan. Signed
            // relations from the verified manifest (when
            // given) always apply; caller --depends/
            // --range-depends may add/tighten. Plan only:
            // removes nothing, exits nonzero when blocked.
            let mut requested: Vec<String> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--request" {
                    let id = args.get(i + 1).ok_or("--request needs an app id")?;
                    if id.is_empty()
                        || id.chars().count() > 128
                        || id.chars().any(|c| c.is_control() || is_format_char(c))
                    {
                        return Err(format!("bad --request app id {id:?}"));
                    }
                    requested.push(id.clone());
                    i += 1;
                }
                i += 1;
            }
            if requested.is_empty() {
                return Err("--uninstall-plan needs at least one --request <app-id>".into());
            }
            let caller_relations = parse_relation_specs(args)?;
            let manifest = match arg_value(args, "--manifest-file") {
                Some(path) => Some(
                    load_signed_manifest_file(std::path::Path::new(path), &cli_pubkey(args)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            };
            if manifest.is_none() {
                println!(
                    "no signed manifest given: signed relations are unknown, only caller --depends/--range-depends apply"
                );
            }
            let relations = merge_relations(
                &manifest
                    .as_ref()
                    .map(relations_from_manifest)
                    .unwrap_or_default(),
                &caller_relations,
            );
            let (caller_ranged, _) = parse_ranged_specs(args)?;
            let ranged = merge_ranged_relations(
                &manifest
                    .as_ref()
                    .map(ranged_relations_from_manifest)
                    .unwrap_or_default(),
                &caller_ranged,
            );
            let policy = UninstallPolicy {
                cascade_dependents: has("--cascade-dependents"),
                remove_orphans: has("--remove-orphans"),
            };
            if has("--uninstall-execute") {
                // Leap-23 on-disk execution: the executor
                // re-plans from the persisted state at --home,
                // journals, removes dependents-first, saves
                // state once. Caller --installed overrides are
                // refused: execution acts on real records only.
                if has("--installed") {
                    return Err(
                        "--uninstall-execute acts on persisted state; --installed overrides are plan-only"
                            .into(),
                    );
                }
                let home = arg_value(args, "--home")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(store_home);
                let report = execute_uninstall_batch(
                    &home,
                    &requested,
                    &relations,
                    &ranged,
                    &policy,
                    now_unix(),
                )?;
                print!("{}", report.report_text());
                return Ok(());
            }
            let plan = plan_uninstall(
                &requested,
                &installed_set(args)?,
                &relations,
                &ranged,
                &policy,
            );
            print!("{}", plan.report_text());
            println!("plan only: nothing was removed");
            if !plan.can_proceed() {
                return Err(format!("uninstall blocked: {}", plan.summary()));
            }
            return Ok(());
        }
        if has("--recover-uninstalls") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let report = recover_uninstalls(&home, now_unix())?;
            if report.removed.is_empty() {
                println!("uninstall recovery: no pending journal");
            } else {
                print!("{}", report.report_text());
            }
            return Ok(());
        }
        if has("--install-batch-execute") {
            // Leap-24 on-disk batch install: signed manifest
            // required (artifacts pinned from it), local
            // artifact files only, persisted state is the
            // installed set. Caller --installed refused.
            if has("--installed") {
                return Err(
                    "--install-batch-execute acts on persisted state; --installed overrides are plan-only"
                        .into(),
                );
            }
            let mut requested: Vec<String> = Vec::new();
            let mut artifacts: Vec<(String, std::path::PathBuf)> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--request" => {
                        let id = args.get(i + 1).ok_or("--request needs an app id")?;
                        if id.is_empty()
                            || id.chars().count() > 128
                            || id.chars().any(|c| c.is_control() || is_format_char(c))
                        {
                            return Err(format!("bad --request app id {id:?}"));
                        }
                        requested.push(id.clone());
                        i += 1;
                    }
                    "--artifact" => {
                        let spec = args.get(i + 1).ok_or("--artifact needs <app-id>=<path>")?;
                        let (app, path) = spec
                            .split_once('=')
                            .ok_or_else(|| format!("bad --artifact {spec:?} (want app-id=path)"))?;
                        if app.is_empty()
                            || app.chars().any(|c| c.is_control() || is_format_char(c))
                            || path.is_empty()
                        {
                            return Err(format!("bad --artifact {spec:?} (want app-id=path)"));
                        }
                        artifacts.push((app.to_string(), std::path::PathBuf::from(path)));
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if requested.is_empty() {
                return Err("--install-batch-execute needs at least one --request <app-id>".into());
            }
            let manifest_path = arg_value(args, "--manifest-file").ok_or(
                "--install-batch-execute needs --manifest-file <signed manifest> --pubkey <64 hex>",
            )?;
            let manifest =
                load_signed_manifest_file(std::path::Path::new(manifest_path), &cli_pubkey(args)?)
                    .map_err(|e| e.to_string())?;
            cli_manifest_freshness(&manifest)?;
            cli_channel_gate(args, &manifest)?;
            let caller_relations = parse_relation_specs(args)?;
            let relations = merge_relations(&relations_from_manifest(&manifest), &caller_relations);
            let (caller_ranged, optional_policy) = parse_ranged_specs(args)?;
            let ranged =
                merge_ranged_relations(&ranged_relations_from_manifest(&manifest), &caller_ranged);
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let report = execute_install_batch(
                &home,
                &requested,
                &manifest,
                &relations,
                &ranged,
                &optional_policy,
                &artifacts,
                now_unix(),
            )?;
            print!("{}", report.report_text());
            return Ok(());
        }
        if has("--recover-install-batch") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let report = recover_install_batch(&home, now_unix())?;
            if !report.recovered {
                println!("install batch recovery: no pending journal");
            } else {
                print!("{}", report.report_text());
            }
            return Ok(());
        }
        if has("--resolve-install") {
            // Leap-6 wiring of the Leap-2 deps planner, Leap-8
            // signed lines: relations signed in the verified
            // manifest always apply, caller --depends/--conflicts
            // may only add or tighten; offered entries solely
            // from that manifest (none given = offered unknown,
            // said out loud) + real installed set.
            let mut requested: Vec<String> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--request" {
                    let id = args.get(i + 1).ok_or("--request needs an app id")?;
                    if id.is_empty()
                        || id.chars().count() > 128
                        || id.chars().any(|c| c.is_control() || is_format_char(c))
                    {
                        return Err(format!("bad --request app id {id:?}"));
                    }
                    requested.push(id.clone());
                    i += 1;
                }
                i += 1;
            }
            if requested.is_empty() {
                return Err("--resolve-install needs at least one --request <app-id>".into());
            }
            let caller_relations = parse_relation_specs(args)?;
            let manifest = match arg_value(args, "--manifest-file") {
                Some(path) => Some(
                    load_signed_manifest_file(std::path::Path::new(path), &cli_pubkey(args)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            };
            if manifest.is_none() {
                println!(
                    "no signed manifest given: offered versions are unknown, only already-satisfied installed apps can resolve"
                );
            }
            let signed_relations = manifest
                .as_ref()
                .map(relations_from_manifest)
                .unwrap_or_default();
            if !signed_relations.is_empty() {
                let dep_count: usize = signed_relations.iter().map(|r| r.depends_on.len()).sum();
                let conflict_count: usize = signed_relations
                    .iter()
                    .map(|r| r.conflicts_with.len())
                    .sum();
                println!(
                    "signed relations from verified manifest: {dep_count} depends, {conflict_count} conflicts across {} app(s)",
                    signed_relations.len()
                );
            }
            let relations = merge_relations(&signed_relations, &caller_relations);
            let (caller_ranged, optional_policy) = parse_ranged_specs(args)?;
            let signed_ranged = manifest
                .as_ref()
                .map(ranged_relations_from_manifest)
                .unwrap_or_default();
            if !signed_ranged.is_empty() {
                println!(
                    "signed ranged relations from verified manifest: {}",
                    signed_ranged.len()
                );
            }
            let ranged = merge_ranged_relations(&signed_ranged, &caller_ranged);
            let offered: Vec<ManifestEntry> = manifest
                .as_ref()
                .map(|m| m.entries.clone())
                .unwrap_or_default();
            let installed = installed_set(args)?;
            let free_disk =
                match arg_value(args, "--free-disk-bytes") {
                    Some(v) => Some(parse_canonical_u64(v).ok_or_else(|| {
                        format!("--free-disk-bytes needs a byte count, got {v:?}")
                    })?),
                    None => None,
                };
            let full = resolve_install_full(
                &requested,
                &relations,
                &ranged,
                &offered,
                &installed,
                &optional_policy,
            );
            let plan = &full.plan;
            for line in format_resolution_plan(plan, free_disk) {
                println!("{line}");
            }
            for line in format_skipped(&full.skipped) {
                println!("{line}");
            }
            if !plan.can_proceed() {
                return Err(format!("resolution blocked: {}", plan.summary()));
            }
            if plan.space_verdict(free_disk).blocks() {
                return Err("resolution blocked: not enough free disk space".into());
            }
            return Ok(());
        }
        if has("--updates-report") {
            // Leap-30 aggregated updates report over a
            // signature-verified manifest file: security
            // first, held named, download/delta totals.
            // Plan only; downloads and installs nothing.
            let manifest_path = arg_value(args, "--manifest-file").ok_or(
                "--updates-report needs --manifest-file <signed manifest> --pubkey <64 hex>",
            )?;
            let manifest =
                load_signed_manifest_file(std::path::Path::new(manifest_path), &cli_pubkey(args)?)
                    .map_err(|e| e.to_string())?;
            cli_manifest_freshness(&manifest)?;
            let installed = installed_set(args)?;
            let offers = check_updates(&installed, &manifest);
            let home = store_home();
            let state = load_state(&home)?.unwrap_or_default();
            let now = now_unix();
            let policy = state.update_policy_for_manifest(&manifest);
            let evaluated =
                evaluate_offers(&offers, &Channel::parse(&manifest.channel), &policy, now);
            print!("{}", build_updates_report(&evaluated).report_text());
            print_revoked_warnings(&installed, &manifest);
            return Ok(());
        }
        if has("--host-conditions") {
            for line in probe_real_host_conditions().lines() {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--plan-updates") {
            // Leap-5 wiring of the Leap-4 scheduling planner:
            // policy (file or default notify-only) + caller-
            // stated pending updates and device conditions ->
            // deterministic queue plan. Plan only.
            let policy = match arg_value(args, "--policy-file") {
                Some(path) => {
                    let bytes = read_bounded(path, 65_536, "policy file")?;
                    let text = String::from_utf8(bytes)
                        .map_err(|_| "policy file must be UTF-8 text".to_string())?;
                    AutoUpdatePolicy::from_text(&text)
                        .map_err(|e| format!("bad policy file {path}: {e}"))?
                }
                None => AutoUpdatePolicy::default(),
            };
            let mut pending: Vec<PendingUpdate> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--pending" {
                    let spec = args.get(i + 1).ok_or("--pending needs a spec")?;
                    pending.push(parse_pending_spec(spec)?);
                    i += 1;
                }
                i += 1;
            }
            if pending.len() > MAX_PENDING_UPDATES {
                return Err(format!(
                    "too many --pending updates ({} > {MAX_PENDING_UPDATES})",
                    pending.len()
                ));
            }
            let parse_num = |flag: &str| -> Result<Option<i64>, String> {
                match arg_value(args, flag) {
                    Some(v) => parse_canonical_i64(v)
                        .map(Some)
                        .ok_or_else(|| format!("{flag} needs an integer, got {v:?}")),
                    None => Ok(None),
                }
            };
            let now = parse_num("--now")?.unwrap_or_else(now_unix);
            let offset = parse_num("--utc-offset-minutes")?.unwrap_or(0);
            if !(-720..=840).contains(&offset) {
                return Err(format!("--utc-offset-minutes {offset} out of range"));
            }
            let battery = parse_num("--battery-pct")?;
            if battery.is_some_and(|b| !(0..=100).contains(&b)) {
                return Err("--battery-pct must be 0..=100".into());
            }
            // Leap-7: --probe-host seeds from real sysfs facts;
            // explicit condition flags always override the probe.
            let probed = if has("--probe-host") {
                let probe = probe_real_host_conditions();
                for line in probe.lines() {
                    println!("{line}");
                }
                probe.conditions
            } else {
                DeviceConditions::default()
            };
            let conditions = DeviceConditions {
                metered_connection: has("--metered") || probed.metered_connection,
                on_battery: has("--on-battery") || probed.on_battery,
                battery_percent: battery.map(|b| b as u8).or(probed.battery_percent),
                charging: has("--charging") || probed.charging,
                user_active: has("--user-active") || probed.user_active,
                free_disk_bytes: parse_num("--free-disk-bytes")?
                    .map(|n| u64::try_from(n).map_err(|_| "--free-disk-bytes must be >= 0"))
                    .transpose()?,
            };
            let throughput = parse_num("--throughput-bps")?
                .map(|n| u64::try_from(n).map_err(|_| "--throughput-bps must be >= 0"))
                .transpose()?;
            let plan = policy.plan_queue(&pending, &conditions, now, offset as i32, throughput);
            for line in format_queue_plan(&policy, &plan) {
                println!("{line}");
            }
            return Ok(());
        }

        if has("--export-state") || has("--import-state") {
            // Portability bundle (portability.rs): export is
            // read-only; import previews by default and only
            // persists with an explicit --apply.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let state = load_state(&home)?.unwrap_or_default();
            if has("--export-state") {
                let out = arg_value(args, "--out").ok_or("--export-state needs --out <file>")?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                std::fs::write(out, export_state(&state, now))
                    .map_err(|e| format!("writing {out}: {e}"))?;
                println!(
                    "exported store state to {out} ({} installed, channel {}; device id not exported)",
                    state.installed.len(),
                    state.channel.name()
                );
                return Ok(());
            }
            let file =
                arg_value(args, "--import-state").ok_or("--import-state needs a bundle file")?;
            let text = std::fs::read_to_string(file).map_err(|e| format!("reading {file}: {e}"))?;
            let bundle = parse_bundle(&text)?;
            let policy = match arg_value(args, "--policy") {
                Some(name) => ImportPolicy::parse(name)
                    .ok_or("--policy must be replace|merge-newer|policy-only")?,
                None => ImportPolicy::MergeNewer,
            };
            let preview = preview_import(&state, &bundle, policy);
            println!("import preview ({}): {}", policy.name(), preview.summary());
            for (id, v) in &preview.installed_added {
                println!("  add installed {id} {}", v.raw);
            }
            for (id, from, to) in &preview.installed_changed {
                println!("  change installed {id} {} -> {}", from.raw, to.raw);
            }
            for id in &preview.installed_removed {
                println!("  remove installed record {id}");
            }
            for warning in &preview.warnings {
                println!("  note: {warning}");
            }
            if has("--apply") {
                let merged = apply_import(&state, &bundle, policy);
                save_state(&home, &merged)?;
                println!("import applied and saved");
            } else {
                println!("preview only; re-run with --apply to persist");
            }
            return Ok(());
        }
        if has("--wishlist") || has("--wishlist-toggle") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut wishlist = load_wishlist(&home)?.unwrap_or_default();
            if let Some(app_id) = arg_value(args, "--wishlist-toggle") {
                if builtin_catalog().get(app_id).is_none() {
                    return Err(format!("{app_id:?} is not in the catalog"));
                }
                let collection = arg_value(args, "--collection").unwrap_or(DEFAULT_COLLECTION);
                let wished = wishlist.toggle(app_id, collection)?;
                save_wishlist(&home, &wishlist)?;
                println!(
                    "{app_id} {} {collection} (local only)",
                    if wished { "wished in" } else { "removed from" }
                );
            }
            if wishlist.entries.is_empty() {
                println!("wishlist: empty (local only; nothing transmitted)");
            } else {
                for (collection, apps) in wishlist.collections() {
                    println!("{collection}: {}", apps.join(", "));
                }
                println!("wishlist: {} (local only)", wishlist.summary());
            }
            return Ok(());
        }

        if has("--reviews") || has("--review-submit") || has("--review-moderate") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut reviews = load_reviews(&home)?.unwrap_or_default();
            if let Some(app_id) = arg_value(args, "--review-submit") {
                if builtin_catalog().get(app_id).is_none() {
                    return Err(format!("{app_id:?} is not in the catalog"));
                }
                let author =
                    arg_value(args, "--author").ok_or("--review-submit needs --author <name>")?;
                let stars: u8 = u8::try_from(
                    parse_canonical_u64(
                        arg_value(args, "--stars").ok_or("--review-submit needs --stars <1-5>")?,
                    )
                    .ok_or("--stars must be 1-5")?,
                )
                .map_err(|_| "--stars must be 1-5")?;
                let title =
                    arg_value(args, "--title").ok_or("--review-submit needs --title <text>")?;
                let body =
                    arg_value(args, "--body").ok_or("--review-submit needs --body <text>")?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let review = reviews.submit(app_id, author, stars, title, body, now)?;
                save_reviews(&home, &reviews)?;
                println!(
                    "review {} submitted pending (local only; not published)",
                    review.id
                );
            }
            if let Some(review_id) = arg_value(args, "--review-moderate") {
                let state = ReviewState::parse(
                    arg_value(args, "--state").ok_or("--review-moderate needs --state <state>")?,
                )?;
                let review = reviews.moderate(review_id, state)?;
                save_reviews(&home, &reviews)?;
                println!(
                    "review {} now {} (local only)",
                    review.id,
                    review.state.token()
                );
            }
            for line in reviews.lines(arg_value(args, "--app-id"), 512) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--download-queue") || has("--download-queue-apply") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut queue = load_queue(&home)?.unwrap_or_default();
            if let Some(action) = arg_value(args, "--download-queue-apply") {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let entry = queue.apply(action, now)?;
                save_queue(&home, &queue)?;
                println!("queue: {}", entry.label());
            }
            for line in queue.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--storage")
            || has("--storage-record")
            || has("--storage-clear-plan")
            || has("--storage-measure")
            || has("--storage-clear")
        {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut usage = load_usage(&home)?.unwrap_or_default();
            if let Some(app_id) = arg_value(args, "--storage-record") {
                if builtin_catalog().get(app_id).is_none() {
                    return Err(format!("{app_id:?} is not in the catalog"));
                }
                let sizes = parse_sizes(
                    arg_value(args, "--sizes")
                        .ok_or("--storage-record needs --sizes app=N,cache=N,...")?,
                )?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let recorded = usage.record(app_id, sizes, now)?;
                save_usage(&home, &usage)?;
                println!("recorded {}", recorded.label());
            }
            if has("--storage-clear-plan") {
                let plan = usage.clear_cache_plan(arg_value(args, "--app-id"), has("--confirm"))?;
                for line in plan.lines() {
                    println!("{line}");
                }
                return Ok(());
            }
            if let Some(app_id) = arg_value(args, "--storage-measure") {
                if builtin_catalog().get(app_id).is_none() {
                    return Err(format!("{app_id:?} is not in the catalog"));
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (recorded, measured) = measure_and_record(&mut usage, &home, app_id, now)?;
                save_usage(&home, &usage)?;
                println!("measured live: {}", recorded.label());
                for m in &measured {
                    println!("{}", m.line(app_id));
                }
                return Ok(());
            }
            if has("--storage-clear") {
                let app_id = arg_value(args, "--app-id");
                if !has("--confirm") {
                    // Dry-run: live-measure, plan, delete nothing.
                    match app_id {
                        Some(id) => {
                            let measured = measure_app_storage(&home, id)?;
                            println!("dry-run (no --confirm): nothing deleted");
                            for m in &measured {
                                println!("{}", m.line(id));
                            }
                        }
                        None => {
                            println!("dry-run (no --confirm): nothing deleted; recorded plan:");
                            match usage.clear_cache_plan(None, false) {
                                Ok(plan) => {
                                    for line in plan.lines() {
                                        println!("{line}");
                                    }
                                }
                                Err(e) => println!("{e}"),
                            }
                        }
                    }
                    return Ok(());
                }
                let report = execute_clear_cache(&home, app_id, true)?;
                for line in report.lines() {
                    println!("{line}");
                }
                // Refresh recorded sizes for cleared apps.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut apps: Vec<String> =
                    report.cleared.iter().map(|c| c.app_id.clone()).collect();
                apps.sort();
                apps.dedup();
                let mut changed = false;
                for app in apps {
                    if usage.entries.iter().any(|e| e.app_id == app)
                        && measure_and_record(&mut usage, &home, &app, now).is_ok()
                    {
                        changed = true;
                    }
                }
                if changed {
                    save_usage(&home, &usage)?;
                }
                return Ok(());
            }
            for line in usage.lines(arg_value(args, "--app-id"), 128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--gift-validate") || has("--gift-plan") || has("--gift-plans") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            if let Some(code) = arg_value(args, "--gift-validate") {
                let masked = validate_code(code)?;
                println!(
                    "{masked} is well-formed (format + checksum only; value and validity need a store backend that does not exist; code not stored)"
                );
                return Ok(());
            }
            let mut plans = load_gift_plans(&home)?.unwrap_or_default();
            if let Some(code) = arg_value(args, "--gift-plan") {
                let denomination = arg_value(args, "--denomination")
                    .ok_or("--gift-plan needs --denomination <label>")?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let plan = plans.plan(code, denomination, now)?;
                save_gift_plans(&home, &plans)?;
                println!("recorded redeem plan {}", plan.label());
            }
            for line in plans.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--sharing") || has("--sharing-record") || has("--sharing-plan") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut sharing = load_sharing(&home)?.unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Some(app_id) = arg_value(args, "--sharing-record") {
                let owner =
                    arg_value(args, "--owner").ok_or("--sharing-record needs --owner <label>")?;
                let state = ShareState::parse(
                    arg_value(args, "--state").ok_or("--sharing-record needs --state <state>")?,
                )?;
                let members: Vec<String> = arg_value(args, "--members")
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                let line = sharing.record(app_id, owner, state, members, now)?;
                save_sharing(&home, &sharing)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--sharing-plan") {
                let member =
                    arg_value(args, "--member").ok_or("--sharing-plan needs --member <label>")?;
                for line in sharing.share_plan(app_id, member)? {
                    println!("{line}");
                }
                if !has("--confirm") {
                    println!("plan only: re-run with --confirm to record it locally");
                    return Ok(());
                }
                let entry = sharing.get(app_id).expect("share plan checked").clone();
                let mut members = entry.members.clone();
                members.push(member.to_string());
                sharing.record(
                    app_id,
                    &entry.owner_label,
                    ShareState::SharedOut,
                    members,
                    now,
                )?;
                save_sharing(&home, &sharing)?;
                println!("recorded share plan locally; nobody was invited or granted access");
            }
            for line in sharing.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--bundles")
            || has("--bundle-record")
            || has("--bundle-quote")
            || has("--bundle-plan")
        {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut bundles = load_bundles(&home)?.unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Some(spec) = arg_value(args, "--bundle-record") {
                let line = bundles.record_bundle(Bundle::parse_spec(spec)?)?;
                save_bundles(&home, &bundles)?;
                println!("recorded {line}");
            }
            let owned: Vec<String> = arg_value(args, "--owned")
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if let Some(bundle_id) = arg_value(args, "--bundle-quote") {
                let bundle = bundles
                    .get(bundle_id)
                    .ok_or_else(|| format!("no bundle {bundle_id:?} recorded"))?;
                for line in bundle.quote(&owned)?.lines() {
                    println!("{line}");
                }
                return Ok(());
            }
            if let Some(bundle_id) = arg_value(args, "--bundle-plan") {
                let bundle = bundles
                    .get(bundle_id)
                    .ok_or_else(|| format!("no bundle {bundle_id:?} recorded"))?
                    .clone();
                for line in bundle.quote(&owned)?.lines() {
                    println!("{line}");
                }
                if !has("--confirm") {
                    println!("plan only: re-run with --confirm to record it locally");
                    return Ok(());
                }
                bundles.record_plan(bundle_id, &owned, now)?;
                save_bundles(&home, &bundles)?;
                println!("recorded complete-my-bundle plan locally; nothing was bought");
            }
            for line in bundles.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--price-history") || has("--price-record") || has("--price-alert") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut history = load_price_history(&home)?.unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Some(app_id) = arg_value(args, "--price-record") {
                let currency =
                    arg_value(args, "--currency").ok_or("--price-record needs --currency <USD>")?;
                let price_cents: u64 = parse_canonical_u64(
                    arg_value(args, "--price-cents")
                        .ok_or("--price-record needs --price-cents <n>")?,
                )
                .ok_or("--price-cents must be a non-negative integer")?;
                let lines = history.record_observation(PriceObservation {
                    app_id: app_id.to_string(),
                    currency: currency.to_string(),
                    price_cents,
                    source: arg_value(args, "--source")
                        .unwrap_or("recorded")
                        .to_string(),
                    observed_unix: now,
                })?;
                save_price_history(&home, &history)?;
                for line in lines {
                    println!("{line}");
                }
            }
            if let Some(app_id) = arg_value(args, "--price-alert") {
                let currency =
                    arg_value(args, "--currency").ok_or("--price-alert needs --currency <USD>")?;
                let target_cents: u64 = parse_canonical_u64(
                    arg_value(args, "--target-cents")
                        .ok_or("--price-alert needs --target-cents <n>")?,
                )
                .ok_or("--target-cents must be a non-negative integer")?;
                for line in history.alert_plan(app_id, currency, target_cents)? {
                    println!("{line}");
                }
                if !has("--confirm") {
                    println!("plan only: re-run with --confirm to record it locally");
                    return Ok(());
                }
                let line = history.record_alert(SaleAlert {
                    app_id: app_id.to_string(),
                    currency: currency.to_string(),
                    target_cents,
                    state: AlertState::Armed,
                    created_unix: now,
                    expires_unix: None,
                })?;
                save_price_history(&home, &history)?;
                println!("recorded {line} locally; nobody was notified and nothing was bought");
            }
            for line in history.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }

        if has("--app-detail")
            || has("--detail-media")
            || has("--detail-permission")
            || has("--detail-privacy")
            || has("--detail-plan")
        {
            // Leap-37: recorded media gallery + permission/
            // privacy declarations; local only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut detail = load_app_detail(&home)?.unwrap_or_default();
            if let Some(app_id) = arg_value(args, "--detail-media") {
                let num = |flag: &str| -> Result<u64, String> {
                    parse_canonical_u64(
                        arg_value(args, flag)
                            .ok_or_else(|| format!("--detail-media needs {flag} <n>"))?,
                    )
                    .ok_or_else(|| format!("{flag} must be a non-negative integer"))
                };
                let line = detail.record_media(MediaItem {
                    app_id: app_id.to_string(),
                    kind: MediaKind::parse(
                        arg_value(args, "--kind").ok_or("--detail-media needs --kind <kind>")?,
                    )?,
                    label: arg_value(args, "--label")
                        .ok_or("--detail-media needs --label <name>")?
                        .to_string(),
                    alt_text: arg_value(args, "--alt")
                        .ok_or("--detail-media needs --alt <text>")?
                        .to_string(),
                    width: num("--width")?,
                    height: num("--height")?,
                })?;
                save_app_detail(&home, &detail)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--detail-permission") {
                let line = detail.record_permission(PermissionDeclaration {
                    app_id: app_id.to_string(),
                    name: arg_value(args, "--name")
                        .ok_or("--detail-permission needs --name <name>")?
                        .to_string(),
                    purpose: arg_value(args, "--purpose")
                        .ok_or("--detail-permission needs --purpose <text>")?
                        .to_string(),
                    required: has("--required"),
                })?;
                save_app_detail(&home, &detail)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--detail-privacy") {
                let line = detail.record_privacy(PrivacyDeclaration {
                    app_id: app_id.to_string(),
                    category: arg_value(args, "--category")
                        .ok_or("--detail-privacy needs --category <name>")?
                        .to_string(),
                    use_: PrivacyUse::parse(
                        arg_value(args, "--use").ok_or("--detail-privacy needs --use <use>")?,
                    )?,
                    purpose: arg_value(args, "--purpose").unwrap_or("").to_string(),
                })?;
                save_app_detail(&home, &detail)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--detail-plan") {
                for line in detail.declare_plan(app_id)? {
                    println!("{line}");
                }
                println!("plan only: nothing was recorded, verified, published or granted");
                return Ok(());
            }
            if let Some(app_id) = arg_value(args, "--app-id") {
                for line in detail.declare_plan(app_id)? {
                    println!("{line}");
                }
                return Ok(());
            }
            for line in detail.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--compat")
            || has("--compat-device")
            || has("--compat-require")
            || has("--compat-check")
        {
            // Leap-38: recorded install size + device
            // compatibility; recorded facts only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_compat(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--compat-device") {
                let line = book.record_device(DeviceProfile::parse_spec(spec)?)?;
                save_compat(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(spec) = arg_value(args, "--compat-require") {
                let line = book.record_requirements(AppRequirements::parse_spec(spec)?)?;
                save_compat(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--compat-check") {
                for line in book.check_plan(app_id)? {
                    println!("{line}");
                }
                println!("check only: nothing was downloaded, installed or probed");
                return Ok(());
            }
            if let Some(app_id) = arg_value(args, "--app-id") {
                for line in book.check_plan(app_id)? {
                    println!("{line}");
                }
                return Ok(());
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }

        if has("--editorial")
            || has("--editorial-record")
            || has("--editorial-add")
            || has("--editorial-transition")
            || has("--editorial-plan")
        {
            // Leap-39: recorded editorial collections;
            // local only, no store server.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_editorial(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--editorial-record") {
                let line = book.record(Collection::parse_spec(spec)?)?;
                save_editorial(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(collection_id) = arg_value(args, "--editorial-add") {
                let app_id =
                    arg_value(args, "--app-id").ok_or("--editorial-add needs --app-id <id>")?;
                for line in book.add_app(collection_id, app_id)? {
                    println!("{line}");
                }
                save_editorial(&home, &book)?;
            }
            if let Some(collection_id) = arg_value(args, "--editorial-plan") {
                for line in book.publish_plan(collection_id)? {
                    println!("{line}");
                }
                println!("plan only: nothing was published");
                return Ok(());
            }
            if let Some(collection_id) = arg_value(args, "--editorial-transition") {
                let next = CollectionState::parse(
                    arg_value(args, "--state")
                        .ok_or("--editorial-transition needs --state draft|published|archived")?,
                )?;
                if has("--confirm") {
                    for line in book.transition(collection_id, next)? {
                        println!("{line}");
                    }
                    save_editorial(&home, &book)?;
                } else {
                    for line in book.publish_plan(collection_id)? {
                        println!("{line}");
                    }
                    println!(
                        "plan only: re-run with --confirm to move {collection_id:?} to {} locally",
                        next.key()
                    );
                    return Ok(());
                }
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--parental")
            || has("--parental-profile")
            || has("--parental-rating")
            || has("--parental-check")
            || has("--parental-request")
            || has("--parental-approve")
        {
            // Leap-39: parental controls / age-rating gate
            // over recorded facts; local only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_parental(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--parental-profile") {
                let line = book.record_profile(FamilyProfile::parse_spec(spec)?)?;
                save_parental(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(spec) = arg_value(args, "--parental-rating") {
                let line = book.record_rating(AppRating::parse_spec(spec)?)?;
                save_parental(&home, &book)?;
                println!("recorded {line}");
            }
            let pair = |flag: &str| -> Result<Option<(String, String)>, String> {
                match arg_value(args, flag) {
                    Some(value) => {
                        let (profile, app_id) = value
                            .split_once(':')
                            .ok_or_else(|| format!("{flag} wants <profile>:<app-id>"))?;
                        Ok(Some((profile.to_string(), app_id.to_string())))
                    }
                    None => Ok(None),
                }
            };
            if let Some((profile, app_id)) = pair("--parental-request")? {
                for line in book.request_approval(&profile, &app_id)? {
                    println!("{line}");
                }
                save_parental(&home, &book)?;
            }
            if let Some((profile, app_id)) = pair("--parental-approve")? {
                let decision = ApprovalState::parse(
                    arg_value(args, "--decision")
                        .ok_or("--parental-approve needs --decision approved|denied")?,
                )?;
                if has("--confirm") {
                    for line in book.apply_decision(&profile, &app_id, decision)? {
                        println!("{line}");
                    }
                    save_parental(&home, &book)?;
                } else {
                    for line in book.check(&profile, &app_id)? {
                        println!("{line}");
                    }
                    println!(
                        "plan only: re-run with --confirm to decide {profile:?} / {app_id:?} as {}",
                        decision.key()
                    );
                    return Ok(());
                }
            }
            if let Some((profile, app_id)) = pair("--parental-check")? {
                for line in book.check(&profile, &app_id)? {
                    println!("{line}");
                }
                println!("check only: nothing was installed or bought");
                return Ok(());
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--preorder")
            || has("--preorder-offer")
            || has("--preorder-reserve")
            || has("--preorder-cancel")
            || has("--preorder-transition")
            || has("--preorder-plan")
        {
            // Leap-40: recorded pre-order offers +
            // reservations; local only, nothing charged.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_preorder(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--preorder-offer") {
                let line = book.record_offer(Offer::parse_spec(spec)?)?;
                save_preorder(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(app_id) = arg_value(args, "--preorder-reserve") {
                let edition = arg_value(args, "--edition").unwrap_or("standard");
                for line in book.reserve(app_id, edition, has("--auto-download"))? {
                    println!("{line}");
                }
                save_preorder(&home, &book)?;
            }
            if let Some(app_id) = arg_value(args, "--preorder-cancel") {
                for line in book.cancel_reservation(app_id)? {
                    println!("{line}");
                }
                save_preorder(&home, &book)?;
            }
            if let Some(app_id) = arg_value(args, "--preorder-plan") {
                let today =
                    arg_value(args, "--today").ok_or("--preorder-plan needs --today YYYY-MM-DD")?;
                for line in book.release_plan(app_id, today)? {
                    println!("{line}");
                }
                println!("plan only: nothing was charged or downloaded");
                return Ok(());
            }
            if let Some(app_id) = arg_value(args, "--preorder-transition") {
                let next = OfferState::parse(arg_value(args, "--state").ok_or(
                    "--preorder-transition needs --state announced|open|closed|released|cancelled",
                )?)?;
                if has("--confirm") {
                    for line in book.transition_offer(app_id, next)? {
                        println!("{line}");
                    }
                    save_preorder(&home, &book)?;
                } else {
                    println!(
                        "plan only: re-run with --confirm to move {app_id:?} to {} locally",
                        next.key()
                    );
                    return Ok(());
                }
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--addons")
            || has("--addon-record")
            || has("--addon-own")
            || has("--addons-quote")
            || has("--addon-plan")
        {
            // Leap-40: recorded add-on catalog + ownership;
            // local only, nothing bought or installed.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_addons(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--addon-record") {
                let line = book.record_addon(Addon::parse_spec(spec)?)?;
                save_addons(&home, &book)?;
                println!("recorded {line}");
            }
            if let Some(addon_id) = arg_value(args, "--addon-own") {
                let state = OwnershipState::parse(
                    arg_value(args, "--state")
                        .ok_or("--addon-own needs --state owned|wishlist|refunded")?,
                )?;
                if has("--confirm") {
                    for line in book.set_ownership(addon_id, state)? {
                        println!("{line}");
                    }
                    save_addons(&home, &book)?;
                } else {
                    println!(
                        "plan only: re-run with --confirm to mark {addon_id:?} as {} locally",
                        state.key()
                    );
                    return Ok(());
                }
            }
            if let Some(app_id) = arg_value(args, "--addons-quote") {
                for line in book.collection_quote(app_id)? {
                    println!("{line}");
                }
                println!("quote only: nothing was bought");
                return Ok(());
            }
            if let Some(addon_id) = arg_value(args, "--addon-plan") {
                let version = arg_value(args, "--installed-version").unwrap_or("");
                for line in book.install_plan(addon_id, version)? {
                    println!("{line}");
                }
                println!("plan only: nothing was installed");
                return Ok(());
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }

        if has("--update-notes-diff") || has("--notes-record") {
            // Leap-41: recorded update-notes diff; local
            // only, nothing downloaded or installed.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = if let Some(app_id) = arg_value(args, "--notes-app") {
                let from = arg_value(args, "--from-version")
                    .ok_or("--notes-app needs --from-version <v>")?;
                let to =
                    arg_value(args, "--to-version").ok_or("--notes-app needs --to-version <v>")?;
                UpdateNotesDiffBook::parse_spec(
                    app_id,
                    from,
                    to,
                    arg_value(args, "--old-notes").unwrap_or(""),
                    arg_value(args, "--new-notes").unwrap_or(""),
                )?
            } else {
                load_update_notes_diff(&home)?.unwrap_or_default()
            };
            if let Some(spec) = arg_value(args, "--notes-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_update_notes_diff(&home, &book)?;
                println!(
                    "recorded update notes diff at {}",
                    update_notes_diff_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--sandbox-grants") || has("--grant-record") {
            // Leap-41: recorded sandbox grants; local
            // decisions only, no live host grant.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_sandbox_grants(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--grant-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_sandbox_grants(&home, &book)?;
                println!(
                    "recorded sandbox grants at {}",
                    sandbox_grants_path(&home).display()
                );
            }
            let today_day: u64 = match arg_value(args, "--grants-as-of") {
                Some(day) => parse_canonical_u64(day)
                    .ok_or_else(|| format!("--grants-as-of wants a day number, got {day:?}"))?,
                None => 0,
            };
            for line in book.lines_as_of(today_day, 128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--dev-responses") || has("--response-record") {
            // Leap-42: recorded developer responses; local
            // only, nothing published.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_dev_responses(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--response-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_dev_responses(&home, &book)?;
                println!(
                    "recorded developer responses at {}",
                    dev_responses_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--search-facets") || has("--facets-record") {
            // Leap-42: recorded search filters/facets; no
            // server is searched.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_search_facets(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--facets-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_search_facets(&home, &book)?;
                println!(
                    "recorded search facets at {}",
                    search_facets_path(&home).display()
                );
            }
            let filter = FacetFilter::parse_spec(arg_value(args, "--facets-filter").unwrap_or(""))?;
            for line in book.lines_filtered(&filter, 128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--bundle-depth") || has("--bundle-depth-record") {
            // Leap-43: recorded bundle_depth model; local model only; no checkout, refund or gift executed.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_bundle_depth(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--bundle-depth-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_bundle_depth(&home, &book)?;
                println!(
                    "recorded bundle_depth at {}",
                    bundle_depth_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--region-pricing") || has("--region-record") {
            // Leap-43: recorded region_pricing model; local model only; conversions are estimates, nothing charged.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_region_pricing(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--region-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_region_pricing(&home, &book)?;
                println!(
                    "recorded region_pricing at {}",
                    region_pricing_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--subscriptions") || has("--subs-record") {
            // Leap-44: recorded subscriptions model; local
            // model only; nothing charged, renewed or
            // cancelled.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_subscriptions(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--subs-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_subscriptions(&home, &book)?;
                println!(
                    "recorded subscriptions at {}",
                    subscriptions_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--update-scheduling") || has("--upd-sched-record") {
            // Leap-45: recorded update_scheduling model; local model only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_update_scheduling(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--upd-sched-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_update_scheduling(&home, &book)?;
                println!(
                    "recorded update_scheduling at {}",
                    update_scheduling_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--family-approvals") || has("--family-record") {
            // Leap-45: recorded family_approvals model; local model only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_family_approvals(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--family-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_family_approvals(&home, &book)?;
                println!(
                    "recorded family_approvals at {}",
                    family_approvals_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--download-history") || has("--dl-hist-record") {
            // Leap-46: recorded download_history model; local model only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_download_history(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--dl-hist-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_download_history(&home, &book)?;
                println!(
                    "recorded download_history at {}",
                    download_history_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--developer-verification") || has("--dev-verif-record") {
            // Leap-46: recorded developer_verification model; local model only.
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_developer_verification(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--dev-verif-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_developer_verification(&home, &book)?;
                println!(
                    "recorded developer_verification at {}",
                    developer_verification_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--ratings-histogram") || has("--ratings-hist-record") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let mut book = load_ratings_histogram(&home)?.unwrap_or_default();
            if let Some(spec) = arg_value(args, "--ratings-hist-record") {
                for line in book.apply_record(spec)? {
                    println!("{line}");
                }
                save_ratings_histogram(&home, &book)?;
                println!(
                    "recorded ratings_histogram at {}",
                    ratings_histogram_path(&home).display()
                );
            }
            for line in book.lines(128) {
                println!("{line}");
            }
            return Ok(());
        }
        if has("--history") {
            // Local activity journal from the persisted state
            // (real mutations only; preview never journals).
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let state = load_state(&home)?.unwrap_or_default();
            let app_filter = arg_value(args, "--app-id");
            let mut shown = 0usize;
            for entry in &state.journal {
                if app_filter.is_some_and(|id| entry.app_id != id) {
                    continue;
                }
                println!("{}", entry.label());
                shown += 1;
            }
            println!(
                "store history: {} ({} shown{})",
                state.journal_summary(),
                shown,
                app_filter
                    .map(|id| format!(" for {id}"))
                    .unwrap_or_default()
            );
            return Ok(());
        }
        if has("--recover-installs") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (report, _state) = recover_installs(&home, now)?;
            println!("install recovery: {}", report.summary());
            if matches!(report.outcome, RecoveryOutcome::Refused(_)) {
                return Err(report.summary());
            }
            return Ok(());
        }
        if has("--audit-library") {
            let home = arg_value(args, "--home")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(store_home);
            // A malformed state file refuses classification rather
            // than calling every real install an orphan.
            let state = load_state(&home)?.unwrap_or_default();
            let manifest = match arg_value(args, "--manifest-file") {
                Some(path) => Some(
                    load_signed_manifest_file(std::path::Path::new(path), &cli_pubkey(args)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            };
            if manifest.is_none() {
                println!("no signed manifest given: integrity is marker self-consistency only (unsigned)");
            }
            let audit = audit_library(&home, &state, manifest.as_ref());
            for finding in &audit.findings {
                println!("{}", finding.label());
            }
            println!("library audit: {}", audit.summary());
            if has("--reclaim") {
                let report = reclaim_library(&home, &state, manifest.as_ref());
                for removed in &report.removed {
                    println!("reclaimed: {removed}");
                }
                println!("library reclaim: {}", report.summary());
                let after = audit_library(&home, &state, manifest.as_ref());
                println!("library audit after reclaim: {}", after.summary());
                if after.attention_count() > 0 {
                    return Err(format!(
                        "library audit: {} finding(s) need attention",
                        after.attention_count()
                    ));
                }
            } else if audit.attention_count() > 0 {
                return Err(format!(
                    "library audit: {} finding(s) need attention",
                    audit.attention_count()
                ));
            }
            return Ok(());
        }
        if has("--check-updates") {
            let Some(config) = remote_config_from_env().map_err(|e| e.to_string())? else {
                println!("no remote store configured yet (no server or pinned signing key)");
                println!("developers: set CRABBY_STORE_MANIFEST_URL + CRABBY_STORE_PUBKEY in a debug build, or use --check-remote");
                return Ok(());
            };
            println!("{}: {}", config.source_label, config.manifest_url);
            let client = crabby_core::net::HttpClient::default();
            let home = store_home();
            let mut state = load_state(&home)?.unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let installed = installed_set(args)?;
            let report = check_remote_updates_gated_report(
                &client,
                &config,
                &installed,
                &home.join("cache"),
                &state.channel.clone(),
                state.last_seen_manifest_epoch,
                now,
            )
            .map_err(|e| e.to_string())?;
            println!("source: {}", report.source_label());
            let (manifest, offers, freshness) = (report.manifest, report.offers, report.freshness);
            if manifest.effective_rollout_percent() < 100 {
                // Stable bucket for the wave; persisted with the
                // accepted-manifest clock below, never transmitted.
                state.ensure_device_id();
            }
            if let Some(epoch) = generated_at_epoch(&manifest.generated_at) {
                state.note_accepted_manifest(epoch);
                save_state(&home, &state)?;
            }
            println!(
                "manifest OK: channel={} generated-at={} entries={} rollout={}% (Ed25519 verified, {})",
                manifest.channel,
                manifest.generated_at,
                manifest.entries.len(),
                manifest.effective_rollout_percent(),
                freshness.label()
            );
            // Same pin/skip/hold + staged-rollout evaluation as
            // the GUI: held offers are named, not hidden.
            let policy = state.update_policy_for_manifest(&manifest);
            let evaluated =
                evaluate_offers(&offers, &Channel::parse(&manifest.channel), &policy, now);
            let offered: Vec<UpdateOffer> = evaluated
                .iter()
                .filter(|(_, d)| d.is_offer())
                .map(|(o, _)| o.clone())
                .collect();
            print_offers(&offered);
            print_revoked_warnings(&installed, &manifest);
            for (offer, decision) in evaluated.iter().filter(|(_, d)| !d.is_offer()) {
                println!(
                    "held: {} v{} -> v{} ({})",
                    offer.app_id,
                    offer.installed,
                    offer.available,
                    decision.label()
                );
            }
            return Ok(());
        }
        if has("--check-remote") {
            let url = arg_value(args, "--check-remote").ok_or("--check-remote needs a URL")?;
            let key = cli_pubkey(args)?;
            let client = crabby_core::net::HttpClient::default();
            let signed =
                fetch_remote_signed_manifest(&client, url, &key).map_err(|e| e.to_string())?;
            let manifest = &signed.manifest;
            cli_manifest_freshness(manifest)?;
            cli_channel_gate(args, manifest)?;
            println!(
                "manifest OK: channel={} generated-at={} entries={} rollout={}% (Ed25519 verified; device bucket not evaluated by --check-remote)",
                manifest.channel,
                manifest.generated_at,
                manifest.entries.len(),
                manifest.effective_rollout_percent()
            );
            if let Some(cache_dir) = arg_value(args, "--cache-dir") {
                let cache_dir = std::path::Path::new(cache_dir);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                // Expired/tampered cache does not brick the
                // check (see check_remote_updates_gated); a
                // signature-verified cache epoch still gates
                // rollback replays.
                let cached = load_cached_manifest(cache_dir, &key, now, None)
                    .ok()
                    .flatten();
                accept_fetched_manifest(manifest, cached.as_ref().map(|c| &c.manifest), now)
                    .map_err(|e| e.to_string())?;
                if let Some(epoch) = cached_manifest_epoch(cache_dir, &key) {
                    if generated_at_epoch(&manifest.generated_at)
                        .is_some_and(|generated| generated < epoch)
                    {
                        return Err(
                            "remote manifest is older than the cached manifest (rollback refused)"
                                .into(),
                        );
                    }
                }
                save_cached_manifest(cache_dir, &signed).map_err(|e| e.to_string())?;
                println!("cached verified manifest in {}", cache_dir.display());
            }
            // Show the merged remote catalog, not just offers.
            let merged = merge_remote_catalog(&builtin_catalog(), manifest, "Remote catalog");
            for app in &merged.apps {
                if manifest.entry(&app.id).is_some() {
                    println!(
                        "catalog: {} {} ({})",
                        app.id,
                        app.version_label(),
                        app.size_label()
                    );
                }
            }
            let installed = installed_set(args)?;
            print_offers(&check_updates(&installed, manifest));
            print_revoked_warnings(&installed, manifest);
            return Ok(());
        }
        if has("--download") {
            let app_id = arg_value(args, "--download").ok_or("--download needs an app id")?;
            let key = cli_pubkey(args)?;
            let stage_dir = arg_value(args, "--stage-dir").ok_or("--stage-dir is required")?;
            if arg_value(args, "--manifest-url").is_some()
                && arg_value(args, "--manifest-file").is_some()
            {
                return Err("--manifest-url and --manifest-file are mutually exclusive".into());
            }
            let manifest = if let Some(url) = arg_value(args, "--manifest-url") {
                let client = crabby_core::net::HttpClient::default();
                fetch_remote_manifest(&client, url, &key).map_err(|e| e.to_string())?
            } else if let Some(path) = arg_value(args, "--manifest-file") {
                load_signed_manifest_file(std::path::Path::new(path), &key)
                    .map_err(|e| e.to_string())?
            } else {
                return Err("--manifest-url or --manifest-file is required".into());
            };
            cli_manifest_freshness(&manifest)?;
            cli_channel_gate(args, &manifest)?;
            let entry = manifest
                .entry(app_id)
                .ok_or_else(|| format!("manifest has no entry for {app_id}"))?
                .clone();
            println!(
                "downloading {} v{} ({}) from {}",
                entry.app_id,
                entry.version,
                format_bytes(entry.size_bytes),
                entry.url
            );
            let client = crabby_core::net::HttpClient::default();
            let base_dir = arg_value(args, "--base-dir").map(std::path::Path::new);
            let mut last_percent = u32::MAX;
            if arg_value(args, "--base-file").is_some()
                != arg_value(args, "--from-version").is_some()
            {
                return Err(
                    "--base-file and --from-version must be given together (delta planning needs both)"
                        .into(),
                );
            }
            let base_bytes = match arg_value(args, "--base-file") {
                Some(path) => Some(read_bounded(path, MAX_ARTIFACT_BYTES, "--base-file")?),
                None => None,
            };
            let base_sha = base_bytes
                .as_ref()
                .map(|b| hex_encode(&foundation::crypto::sha256(b)));
            let installed_version = match arg_value(args, "--from-version") {
                Some(raw) => Some(
                    canonical_version(raw).ok_or_else(|| format!("bad --from-version {raw:?}"))?,
                ),
                None => None,
            };
            let plan = plan_download(&entry, installed_version.as_ref(), base_sha.as_deref());
            if let (DownloadPlan::Delta(d), Some(base)) = (&plan, &base_bytes) {
                println!(
                    "delta update: {} instead of {} (saves {})",
                    format_bytes(d.size_bytes),
                    format_bytes(entry.size_bytes),
                    format_bytes(entry.size_bytes - d.size_bytes)
                );
                let staged = download_delta_and_stage(
                    &client,
                    &entry,
                    d,
                    base,
                    std::path::Path::new(stage_dir),
                    base_dir,
                    &mut |p| {
                        if p.percent() != last_percent {
                            last_percent = p.percent();
                            println!("  {}%", p.percent());
                        }
                        true
                    },
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "staged verified artifact: {} (sha256 {})",
                    staged.staged_path.display(),
                    staged.sha256_hex
                );
                if let Some(install_dir) = arg_value(args, "--install-dir") {
                    let installed = install_staged(
                        std::path::Path::new(stage_dir),
                        std::path::Path::new(install_dir),
                        &entry,
                    )
                    .map_err(|e| e.to_string())?;
                    println!(
                        "installed verified artifact: {}",
                        installed.installed_path.display()
                    );
                }
                return Ok(());
            }
            let staged = download_and_stage(
                &client,
                &entry,
                std::path::Path::new(stage_dir),
                base_dir,
                &mut |p| {
                    if p.percent() != last_percent {
                        last_percent = p.percent();
                        println!("  {}%", p.percent());
                    }
                    true
                },
            )
            .map_err(|e| e.to_string())?;
            println!(
                "staged verified artifact: {} (sha256 {})",
                staged.staged_path.display(),
                staged.sha256_hex
            );
            if let Some(install_dir) = arg_value(args, "--install-dir") {
                let installed = install_staged(
                    std::path::Path::new(stage_dir),
                    std::path::Path::new(install_dir),
                    &entry,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "installed verified artifact: {}",
                    installed.installed_path.display()
                );
            }
            return Ok(());
        }
        if has("--install-staged") {
            let app_id =
                arg_value(args, "--install-staged").ok_or("--install-staged needs an app id")?;
            let version = arg_value(args, "--version")
                .and_then(canonical_version)
                .ok_or("--version <v> is required")?;
            let stage_dir = arg_value(args, "--stage-dir").ok_or("--stage-dir is required")?;
            let install_dir =
                arg_value(args, "--install-dir").ok_or("--install-dir is required")?;
            // The staged marker is unsigned: installing from it
            // alone would trust whoever wrote the stage dir.
            // Require the signed manifest and verify the stage
            // against its entry.
            let manifest_path = arg_value(args, "--manifest-file").ok_or(
                "--manifest-file <signed manifest> is required (staged marker alone is not trusted)",
            )?;
            let pubkey = cli_pubkey(args)?;
            let manifest = load_signed_manifest_file(std::path::Path::new(manifest_path), &pubkey)
                .map_err(|e| e.to_string())?;
            cli_manifest_freshness(&manifest)?;
            cli_channel_gate(args, &manifest)?;
            let entry = manifest
                .entry(app_id)
                .filter(|e| e.version == version)
                .ok_or("signed manifest has no entry for that app/version")?
                .clone();
            let installed = install_staged(
                std::path::Path::new(stage_dir),
                std::path::Path::new(install_dir),
                &entry,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "installed verified artifact: {} (sha256 {})",
                installed.installed_path.display(),
                installed.sha256_hex
            );
            return Ok(());
        }
        if has("--generate-signing-key") {
            let path = arg_value(args, "--generate-signing-key")
                .ok_or("--generate-signing-key needs a seed file path")?;
            let mut seed = [0u8; 32];
            foundation::tls::fill_random(&mut seed)
                .map_err(|_| "OS randomness source unavailable".to_string())?;
            // create_new: never overwrite an existing seed.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path).map_err(|e| {
                format!("cannot create seed file {path} (refusing to overwrite?): {e}")
            })?;
            use std::io::Write;
            writeln!(file, "{}", hex_encode(&seed))
                .map_err(|e| format!("cannot write seed file: {e}"))?;
            let pubkey = foundation::verify::ed25519_public_key(&seed);
            println!(
                "wrote signing seed to {path} (keep offline, back up like a code-signing key)"
            );
            println!(
                "public key (pin this in the binary): {}",
                hex_encode(&pubkey)
            );
            println!(
                "key fingerprint (ceremony read-back): {}",
                key_fingerprint(&pubkey)
            );
            println!("WARNING: anyone with the seed file can sign store manifests. Never commit or upload it.");
            return Ok(());
        }
        if has("--pubkey-from-seed-file") {
            let path = arg_value(args, "--pubkey-from-seed-file")
                .ok_or("--pubkey-from-seed-file needs a path")?;
            let seed = read_seed_file(path)?;
            println!(
                "{}",
                hex_encode(&foundation::verify::ed25519_public_key(&seed))
            );
            return Ok(());
        }
        if has("--sign-manifest") {
            let input = arg_value(args, "--sign-manifest").ok_or("--sign-manifest needs a path")?;
            let seed_path = arg_value(args, "--seed-file").ok_or("--seed-file is required")?;
            let out = arg_value(args, "--out").ok_or("--out is required")?;
            if same_path(input, out) {
                return Err("--out must differ from the unsigned input".into());
            }
            let seed = read_seed_file(seed_path)?;
            let bytes = read_bounded(input, MAX_MANIFEST_BYTES as u64, "unsigned manifest")?;
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("unsigned manifest {input} is not UTF-8"))?;
            let manifest = SignedManifest::parse_unsigned(&text).map_err(|e| e.to_string())?;
            let signed = SignedManifest::sign(manifest, &seed).map_err(|e| e.to_string())?;
            // Never overwrite an existing signed manifest.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            let mut file = options
                .open(out)
                .map_err(|e| format!("cannot create {out} (refusing to overwrite?): {e}"))?;
            use std::io::Write as _;
            file.write_all(signed.to_text().as_bytes())
                .map_err(|e| format!("cannot write {out}: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("cannot write {out}: {e}"))?;
            println!("signed manifest written to {out}");
            println!(
                "public key: {}",
                hex_encode(&foundation::verify::ed25519_public_key(&seed))
            );
            return Ok(());
        }

        if has("--key-fingerprint") {
            let key = cli_pubkey(args)?;
            println!("{}", key_fingerprint(&key));
            return Ok(());
        }
        if has("--make-delta") {
            let base_path = arg_value(args, "--make-delta")
                .ok_or("--make-delta needs <base-file> <target-file>")?;
            let idx = args.iter().position(|a| a == "--make-delta").unwrap();
            let target_path = args
                .get(idx + 2)
                .ok_or("--make-delta needs <base-file> <target-file>")?;
            let out = arg_value(args, "--out").ok_or("--out is required")?;
            if same_path(out, base_path) || same_path(out, target_path) {
                return Err("--out must differ from the base and target files".into());
            }
            let base = read_bounded(base_path, MAX_ARTIFACT_BYTES, "base file")?;
            let target = read_bounded(target_path, MAX_ARTIFACT_BYTES, "target file")?;
            let delta_bytes = create_delta(&base, &target);
            // Prove it reconstructs before writing anything.
            let rebuilt = apply_delta(&base, &delta_bytes).map_err(|e| e.to_string())?;
            if rebuilt != target {
                return Err("delta self-check failed; nothing written".into());
            }
            std::fs::write(out, &delta_bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
            let header = inspect_delta(&delta_bytes).map_err(|e| e.to_string())?;
            println!(
                "delta: {} -> {} ({} bytes, saves {}; worthwhile: {})",
                format_bytes(header.base_len),
                format_bytes(header.target_len),
                delta_bytes.len(),
                format_bytes(header.savings_bytes().max(0) as u64),
                header.worthwhile()
            );
            if let (Some(app_id), Some(from)) = (
                arg_value(args, "--app-id"),
                arg_value(args, "--from-version"),
            ) {
                let url = arg_value(args, "--delta-url").unwrap_or("<delta-url>");
                println!(
                    "manifest line: delta: {}|{}|{}|{}|{}|{}",
                    app_id,
                    from,
                    header.base_sha256_hex,
                    delta_bytes.len(),
                    hex_encode(&foundation::crypto::sha256(&delta_bytes)),
                    url
                );
            }
            return Ok(());
        }
        if has("--apply-delta") {
            let base_path = arg_value(args, "--apply-delta")
                .ok_or("--apply-delta needs <base-file> <delta-file>")?;
            let idx = args.iter().position(|a| a == "--apply-delta").unwrap();
            let delta_path = args
                .get(idx + 2)
                .ok_or("--apply-delta needs <base-file> <delta-file>")?;
            let out = arg_value(args, "--out").ok_or("--out is required")?;
            if same_path(out, base_path) || same_path(out, delta_path) {
                return Err("--out must differ from the base and delta files".into());
            }
            let base = read_bounded(base_path, MAX_ARTIFACT_BYTES, "base file")?;
            let delta_bytes = read_bounded(delta_path, MAX_ARTIFACT_BYTES, "delta file")?;
            let target = apply_delta(&base, &delta_bytes).map_err(|e| e.to_string())?;
            std::fs::write(out, &target).map_err(|e| format!("cannot write {out}: {e}"))?;
            println!(
                "reconstructed {} (sha256 verified)",
                format_bytes(target.len() as u64)
            );
            return Ok(());
        }
        Ok(())
    })();
    let is_cli = [
        "--check-updates",
        "--check-remote",
        "--download",
        "--install-staged",
        "--generate-signing-key",
        "--pubkey-from-seed-file",
        "--sign-manifest",
        "--key-fingerprint",
        "--make-delta",
        "--apply-delta",
        "--audit-library",
        "--recover-installs",
        "--uninstall-plan",
        "--uninstall-execute",
        "--recover-uninstalls",
        "--install-batch-execute",
        "--recover-install-batch",
        "--history",
        "--wishlist",
        "--wishlist-toggle",
        "--reviews",
        "--review-submit",
        "--review-moderate",
        "--download-queue",
        "--download-queue-apply",
        "--storage",
        "--storage-record",
        "--storage-clear-plan",
        "--storage-measure",
        "--storage-clear",
        "--gift-validate",
        "--gift-plan",
        "--gift-plans",
        "--sharing",
        "--sharing-record",
        "--sharing-plan",
        "--bundles",
        "--bundle-record",
        "--bundle-quote",
        "--bundle-plan",
        "--price-history",
        "--price-record",
        "--price-alert",
        "--app-detail",
        "--detail-media",
        "--detail-permission",
        "--detail-privacy",
        "--detail-plan",
        "--compat",
        "--compat-device",
        "--compat-require",
        "--compat-check",
        "--editorial",
        "--editorial-record",
        "--editorial-add",
        "--editorial-transition",
        "--editorial-plan",
        "--parental",
        "--parental-profile",
        "--parental-rating",
        "--parental-check",
        "--parental-request",
        "--parental-approve",
        "--preorder",
        "--preorder-offer",
        "--preorder-reserve",
        "--preorder-cancel",
        "--preorder-plan",
        "--preorder-transition",
        "--addons",
        "--addon-record",
        "--addon-own",
        "--addons-quote",
        "--addon-plan",
        "--update-notes-diff",
        "--notes-record",
        "--sandbox-grants",
        "--grant-record",
        "--dev-responses",
        "--response-record",
        "--search-facets",
        "--facets-record",
        "--bundle-depth",
        "--bundle-depth-record",
        "--region-pricing",
        "--region-record",
        "--subscriptions",
        "--subs-record",
        "--update-scheduling",
        "--upd-sched-record",
        "--family-approvals",
        "--family-record",
        "--download-history",
        "--dl-hist-record",
        "--developer-verification",
        "--dev-verif-record",
        "--ratings-histogram",
        "--ratings-hist-record",
        "--export-state",
        "--import-state",
        "--plan-updates",
        "--resolve-install",
        "--offline-bundle",
        "--present",
        "--volume-bytes",
        "--purpose",
        "--max-manifest-age-days",
        "--target-free-bytes",
        "--host-conditions",
        "--updates-report",
    ]
    .iter()
    .any(|f| has(f));
    if !is_cli {
        return None;
    }
    match result {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("crabby-store: {e}");
            Some(1)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = run_cli(&args) {
        std::process::exit(code);
    }
    let mut theme_kind = ThemeKind::Light;
    let mut render: Option<String> = None;
    let mut start_view = View::Home;
    let mut locale_override: Option<Locale> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return;
            }
            "--once" => {
                print_once();
                return;
            }
            "--theme" => {
                i += 1;
                theme_kind = match args.get(i).map(|s| s.as_str()) {
                    Some("light") => ThemeKind::Light,
                    Some("dark") => ThemeKind::Dark,
                    Some("glass") => ThemeKind::Glass,
                    other => {
                        eprintln!("crabby-store: unknown theme {other:?}");
                        std::process::exit(2);
                    }
                };
            }
            "--view" => {
                i += 1;
                start_view = match args.get(i).map(|s| s.as_str()) {
                    Some("home") => View::Home,
                    Some("updates") => View::Updates,
                    Some("library") => View::Library,
                    Some("detail") => View::Detail,
                    Some("channel") => View::Updates,
                    Some("rollback") => View::Updates,
                    Some("plan") => View::Detail,
                    Some("audit") => View::Library,
                    Some("policy") => View::Updates,
                    Some("rollout") => View::Updates,
                    Some("security") => View::Updates,
                    Some("host") => View::Updates,
                    Some("artifact") => View::Detail,
                    Some("updates-plan") => View::Updates,
                    Some("library-detail") => View::Library,
                    Some("batch") => View::Updates,
                    Some("wishlist") => View::Detail,
                    Some("reviews") => View::Detail,
                    Some("queue") => View::Detail,
                    Some("storage") => View::Detail,
                    Some("gift") => View::Detail,
                    Some("sharing") => View::Detail,
                    Some("bundles") => View::Detail,
                    Some("price") => View::Detail,
                    Some("media") => View::Detail,
                    Some("compat") => View::Detail,
                    Some("editorial") => View::Detail,
                    Some("parental") => View::Detail,
                    Some("preorder") => View::Detail,
                    Some("addons") => View::Detail,
                    Some("notes-diff") => View::Detail,
                    Some("grants") => View::Detail,
                    Some("responses") => View::Detail,
                    Some("facets") => View::Detail,
                    Some("bundle-depth") => View::Detail,
                    Some("region-pricing") => View::Detail,
                    Some("subscriptions") => View::Detail,
                    Some("family-approvals") => View::Detail,
                    Some("update-scheduling") => View::Detail,
                    Some("download-history") => View::Detail,
                    Some("developer-verification") => View::Detail,
                    Some("ratings-histogram") => View::Detail,
                    other => {
                        eprintln!("crabby-store: unknown view {other:?}");
                        std::process::exit(2);
                    }
                };
            }
            "--locale" => {
                i += 1;
                match args.get(i) {
                    Some(tag) => match Locale::try_from_tag(tag) {
                        Some(locale) => locale_override = Some(locale),
                        None => {
                            eprintln!("crabby-store: unsupported --locale {tag:?} (en|es|fr|de)");
                            std::process::exit(2);
                        }
                    },
                    None => {
                        eprintln!("crabby-store: --locale needs a tag (en|es|fr|de)");
                        std::process::exit(2);
                    }
                }
            }
            "--render" => {
                i += 1;
                render = args.get(i).cloned();
                if render.is_none() {
                    eprintln!("crabby-store: --render needs a path");
                    std::process::exit(2);
                }
            }
            "--write-test-manifest" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("crabby-store: --write-test-manifest needs a path");
                    std::process::exit(2);
                };
                let signed = SignedManifest::sign(demo_manifest(), &TEST_SEED)
                    .expect("demo manifest is valid");
                std::fs::write(path, signed.to_text()).expect("write test manifest");
                let pubkey = foundation::verify::ed25519_public_key(&TEST_SEED);
                println!("wrote TEST manifest to {path}");
                println!("test public key: {}", hex_encode(&pubkey));
                println!("WARNING: test key only — never sign real releases with it.");
                return;
            }
            "--check-manifest" => {
                i += 1;
                let Some(path) = args.get(i).cloned() else {
                    eprintln!("crabby-store: --check-manifest needs a path");
                    std::process::exit(2);
                };
                let pubkey_hex = args
                    .windows(2)
                    .find(|w| w[0] == "--pubkey")
                    .map(|w| w[1].clone());
                let Some(pubkey) = pubkey_hex
                    .as_deref()
                    .and_then(hex_decode)
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                else {
                    eprintln!("crabby-store: --check-manifest needs --pubkey <64 hex>");
                    std::process::exit(2);
                };
                match load_signed_manifest_file(std::path::Path::new(&path), &pubkey) {
                    Ok(manifest) => {
                        println!(
                            "manifest OK: channel={} generated-at={} entries={} rollout={}% (device bucket not evaluated by --check-manifest)",
                            manifest.channel,
                            manifest.generated_at,
                            manifest.entries.len(),
                            manifest.effective_rollout_percent()
                        );
                        let installed = installed_set(&args).unwrap_or_default();
                        print_offers(&check_updates(&installed, &manifest));
                        print_revoked_warnings(&installed, &manifest);
                    }
                    Err(e) => {
                        eprintln!("crabby-store: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            other => {
                eprintln!("crabby-store: unknown argument {other:?}\n{HELP}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let theme = match theme_kind {
        ThemeKind::Light => suite::theme_for(ThemeKind::Light),
        ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
    };
    let mut app = App::new(theme);
    if let Some(locale) = locale_override {
        app.locale = locale;
    }
    app.view = start_view;
    if args.iter().any(|a| a == "channel") {
        app.channel_dialog = true;
    }
    if args.iter().any(|a| a == "artifact") {
        // Labeled demo fixture (test-signed manifest) plus the
        // picker; execution refuses in demo mode.
        app.seed_plan_demo();
        app.open_artifact_dialog();
    }
    if args.iter().any(|a| a == "host") {
        // Real probe of this host (read-only sysfs); the
        // dialog names unknowns instead of guessing them.
        app.open_host_dialog();
    }
    if args.iter().any(|a| a == "plan") {
        // Labeled demo fixture only; execution refuses and
        // nothing persists (see `seed_plan_demo`).
        app.seed_plan_demo();
    }
    if args.iter().any(|a| a == "audit") {
        // Labeled demo fixture only; reclaim refuses and
        // nothing deletes (see `seed_audit_demo`).
        app.seed_audit_demo();
    }
    if args.iter().any(|a| a == "policy") {
        // Labeled demo fixture only; policy buttons refuse and
        // nothing persists (see `seed_policy_demo`).
        app.seed_policy_demo();
    }
    if args.iter().any(|a| a == "rollout") {
        // Labeled demo fixture only; policy buttons refuse and
        // nothing persists (see `seed_rollout_demo`).
        app.seed_rollout_demo();
    }
    if args.iter().any(|a| a == "security") {
        // Labeled demo fixture only; policy buttons refuse and
        // nothing persists (see `seed_security_demo`).
        app.seed_security_demo();
    }
    if args.iter().any(|a| a == "updates-plan") {
        // Labeled demo fixture (security-floor scenario) with
        // the update-plan dialog up; nothing persists.
        app.seed_security_demo();
        app.channel_dialog = false;
        app.open_updates_dialog();
    }
    if args.iter().any(|a| a == "library-detail") {
        // Labeled demo audit fixture with the detail dialog
        // up; reclaim refuses in demo mode, nothing deletes.
        app.seed_audit_demo();
        app.open_library_dialog();
        app.reclaim_armed = true;
    }
    if args.iter().any(|a| a == "wishlist") {
        // Labeled demo fixture with the wishlist dialog up;
        // toggles refuse, nothing persists.
        app.seed_wishlist_demo();
    }
    if args.iter().any(|a| a == "reviews") {
        // Labeled demo fixture with the reviews dialog up;
        // submit/approve refuse, nothing persists.
        app.seed_reviews_demo();
    }
    if args.iter().any(|a| a == "storage") {
        // Labeled demo fixture with the storage dialog up;
        // record/plan refuse, nothing persists or deletes.
        app.seed_storage_demo();
    }
    if args.iter().any(|a| a == "gift") {
        // Labeled demo fixture with the gift dialog up;
        // recording refuses, nothing persists.
        app.seed_gift_demo();
    }
    if args.iter().any(|a| a == "sharing") {
        // Labeled demo fixture with the sharing dialog up;
        // recording refuses, nothing persists.
        app.seed_sharing_demo();
    }
    if args.iter().any(|a| a == "bundles") {
        // Labeled demo fixture with the bundles dialog up;
        // recording refuses, nothing persists or is bought.
        app.seed_bundles_demo();
    }
    if args.iter().any(|a| a == "price") {
        // Labeled demo fixture with the price dialog up;
        // recording refuses, nothing persists or is bought.
        app.seed_price_demo();
    }
    if args.iter().any(|a| a == "media") {
        // Labeled demo fixture with the media dialog up;
        // recording refuses, nothing persists.
        app.seed_media_demo();
    }
    if args.iter().any(|a| a == "compat") {
        // Labeled demo fixture with the compat dialog up;
        // recording refuses, nothing persists.
        app.seed_compat_demo();
    }
    if args.iter().any(|a| a == "editorial") {
        // Labeled demo fixture with the editorial dialog
        // up; recording refuses, nothing persists.
        app.seed_editorial_demo();
    }
    if args.iter().any(|a| a == "parental") {
        // Labeled demo fixture with the parental dialog
        // up; recording refuses, nothing persists.
        app.seed_parental_demo();
    }
    if args.iter().any(|a| a == "preorder") {
        // Labeled demo fixture with the preorder dialog
        // up; recording refuses, nothing persists.
        app.seed_preorder_demo();
    }
    if args.iter().any(|a| a == "addons") {
        // Labeled demo fixture with the addons dialog
        // up; recording refuses, nothing persists.
        app.seed_addons_demo();
    }
    if args.iter().any(|a| a == "notes-diff") {
        // Labeled demo fixture with the notes-diff dialog
        // up; recording refuses, nothing persists.
        app.seed_notes_diff_demo();
    }
    if args.iter().any(|a| a == "grants") {
        // Labeled demo fixture with the sandbox-grants
        // dialog up; recording refuses, nothing persists.
        app.seed_grants_demo();
    }
    if args.iter().any(|a| a == "responses") {
        // Labeled demo fixture with the developer-responses
        // dialog up; recording refuses, nothing persists.
        app.seed_responses_demo();
    }
    if args.iter().any(|a| a == "facets") {
        // Labeled demo fixture with the search-facets
        // dialog up; recording refuses, nothing persists.
        app.seed_facets_demo();
    }
    if args.iter().any(|a| a == "bundle-depth") {
        // Labeled demo fixture with the bundle_depth dialog
        // up; recording refuses, nothing persists.
        app.seed_bundle_depth_demo();
    }
    if args.iter().any(|a| a == "region-pricing") {
        // Labeled demo fixture with the region_pricing dialog
        // up; recording refuses, nothing persists.
        app.seed_region_pricing_demo();
    }
    if args.iter().any(|a| a == "subscriptions") {
        // Labeled demo fixture with the subscriptions
        // dialog up; recording refuses, nothing persists.
        app.seed_subscriptions_demo();
    }
    if args.iter().any(|a| a == "update-scheduling") {
        // Labeled demo fixture with the update_scheduling dialog up;
        // recording refuses, nothing persists.
        app.seed_update_scheduling_demo();
    }
    if args.iter().any(|a| a == "family-approvals") {
        // Labeled demo fixture with the family_approvals dialog up;
        // recording refuses, nothing persists.
        app.seed_family_approvals_demo();
    }
    if args.iter().any(|a| a == "download-history") {
        // Labeled demo fixture with the download_history dialog up;
        // recording refuses, nothing persists.
        app.seed_download_history_demo();
    }
    if args.iter().any(|a| a == "developer-verification") {
        // Labeled demo fixture with the developer_verification
        // dialog up; recording refuses, nothing persists.
        app.seed_developer_verification_demo();
    }
    if args.iter().any(|a| a == "ratings-histogram") {
        app.seed_ratings_histogram_demo();
    }
    if args.iter().any(|a| a == "queue") {
        // Labeled demo fixture with the download-queue
        // dialog up; changes refuse, nothing persists.
        app.seed_queue_demo();
    }
    if args.iter().any(|a| a == "batch") {
        // Labeled demo fixture with the batch dialog up;
        // execution/recovery refuse, nothing persists.
        app.seed_batch_demo();
    }
    if args.iter().any(|a| a == "rollback") {
        // Labeled demo fixture only; execution refuses and
        // nothing persists (see `seed_rollback_demo`).
        app.seed_rollback_demo();
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1180u32, 760u32);
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_STORE_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            app.status = "Keyboard focus on Get Crabby Notes. Tab moves, Enter activates.".into();
            // Warm draw registers controls; Tab to the Notes
            // action button so the ring is visible.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..64 {
                if app.a11y.focused_id() == Some("app-action:com.crabbyfiles.notes") {
                    break;
                }
                app.handle_key(Key::Tab, Modifiers::NONE);
            }
        }
        if std::env::var("CRABBY_STORE_RENDER_STATE").as_deref() == Ok("catalog-scroll") {
            // Whole-app fixture: category filter plus a scrolled
            // catalog window with its position label.
            app.category = Some(Category::Productivity);
            app.scroll_rows = 1;
            app.status =
                "Productivity category, scrolled. Scroll controls show the visible range.".into();
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Store".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-store: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9); CRABBY_A11Y_DISABLE=1 opts out.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Store"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut last = Instant::now();
    loop {
        let mut dirty = true;
        match window.next_event(Duration::from_millis(50)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { delta_y, .. }) => {
                let rows = if delta_y > 0.0 {
                    (delta_y.ceil() as i32).max(1)
                } else if delta_y < 0.0 {
                    (delta_y.floor() as i32).min(-1)
                } else {
                    0
                };
                app.scroll_by(rows);
            }
            Some(Event::Text(s)) => {
                // Typing with the search field focused brings Home
                // forward; modal dialogs swallow text (artifact
                // path and batch fields edit their own fields).
                if app.artifact_dialog && app.a11y.focused_id() == Some("artifact-path") {
                    app.artifact_path.push_str(&s);
                    app.artifact_path = app
                        .artifact_path
                        .chars()
                        .filter(|c| !c.is_control() && !is_format_char(*c))
                        .take(1024)
                        .collect();
                    app.artifact_pending = None;
                } else if app.batch_dialog {
                    if let Some(id) = app.a11y.focused_id().map(str::to_string).filter(|id| {
                        matches!(
                            id.as_str(),
                            "batch-apps" | "batch-manifest" | "batch-pubkey" | "batch-artifacts"
                        )
                    }) {
                        let value = format!("{}{s}", app.batch_field_value(&id));
                        app.set_batch_field(&id, value);
                    }
                    // Modal batch dialog swallows other text.
                } else if !app.channel_dialog
                    && !app.host_dialog
                    && !app.artifact_dialog
                    && (app.view == View::Home || app.a11y.focused_id() == Some("search"))
                {
                    app.view = View::Home;
                    let query = format!("{}{s}", app.query);
                    app.set_query(query);
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                if !app.handle_key(key, modifiers) {
                    dirty = false;
                }
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        let dt = last.elapsed().as_secs_f64();
        last = Instant::now();
        app.tick(dt.min(0.25));
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn channel_lines_assess_switch_and_refuse_unverified_rollback() {
        let app = App::new(suite::theme_for(ThemeKind::Light));
        let lines = app.channel_lines();
        assert!(
            lines.iter().any(|l| l.contains("Current channel: stable")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Switch to beta")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Rollback:") && l.contains("no known-good")),
            "{lines:?}"
        );
    }
    #[test]
    fn leap5_plan_updates_cli_parsing_and_formatting() {
        let u =
            parse_pending_spec("crabby-files:0.1.3:0.2.0:1000:1:1700000000:2:1700100000").unwrap();
        assert_eq!(u.app_id, "crabby-files");
        assert!(u.security);
        assert_eq!(u.attempts, 2);
        assert_eq!(u.last_attempt_unix, Some(1_700_100_000));
        assert!(parse_pending_spec("crabby-files:0.1.3").is_err());
        assert!(parse_pending_spec("crabby-files:x:0.2.0:1:0:1").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:1:maybe:1").is_err());
        // Default policy is notify-only: the plan defers and
        // says plainly that nothing ran.
        let policy = AutoUpdatePolicy::default();
        let plan = policy.plan_queue(&[u], &DeviceConditions::default(), 1_700_200_000, 0, None);
        let lines = format_queue_plan(&policy, &plan);
        assert!(lines[0].contains("mode notify"), "{lines:?}");
        assert!(lines[1].contains("defer:notify-only"), "{lines:?}");
        assert!(lines.last().unwrap().contains("nothing was downloaded"));
        assert!(HELP.contains("--plan-updates"));
    }

    #[test]
    fn persisted_state_loads_and_preview_is_never_saved() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-gui-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // No state file: preview seed, not persisted.
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert!(!app.persisted);
        app.set_channel(Channel::Beta);
        assert!(
            !state_path(&dir).exists(),
            "preview channel must not create state"
        );
        // Real state: installed + channel load, channel persists.
        let mut state = StoreState::default();
        state.record_install(
            "com.crabbyfiles.files",
            Version::parse("0.1.3").unwrap(),
            100,
        );
        save_state(&dir, &state).unwrap();
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert!(app.persisted);
        assert_eq!(
            app.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|v| v.raw.as_str()),
            Some("0.1.3")
        );
        app.set_channel(Channel::Nightly);
        assert_eq!(load_state(&dir).unwrap().unwrap().channel, Channel::Nightly);
        // Uninstall removes the persisted record.
        app.uninstall("com.crabbyfiles.files");
        assert!(load_state(&dir).unwrap().unwrap().installed.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap25_gui_recovers_batch_journals_at_startup() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-gui-batch-recovery-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = |s: &str| Version::parse(s).unwrap();
        // Interrupted uninstall batch: record + artifact still
        // present, journal pending. Startup finishes it.
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        save_state(&dir, &state).unwrap();
        let artifact_dir = dir.join("install/com.crabbyfiles.files/0.1.3");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        std::fs::write(artifact_dir.join("artifact.bin"), b"bytes").unwrap();
        let txn = UninstallTxn {
            started_unix: 200,
            removals: vec![("com.crabbyfiles.files".into(), v("0.1.3"))],
        };
        std::fs::write(uninstall_txn_path(&dir), txn.encode()).unwrap();
        let app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert!(app.status.contains("uninstall recovery"), "{}", app.status);
        assert!(app.persisted);
        assert_eq!(
            app.store.state("com.crabbyfiles.files"),
            InstallState::NotInstalled
        );
        assert!(!uninstall_txn_path(&dir).exists());
        assert!(load_state(&dir).unwrap().unwrap().installed.is_empty());

        // Interrupted install batch, item already recorded:
        // startup rolls forward (journal cleared, state kept).
        let bytes: &[u8] = b"files-bytes";
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 300);
        save_state(&dir, &state).unwrap();
        let artifact_dir = dir.join("install/com.crabbyfiles.files/0.1.4");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        std::fs::write(artifact_dir.join("artifact.bin"), bytes).unwrap();
        let txn = InstallBatchTxn {
            started_unix: 400,
            items: vec![BatchInstallItem {
                app_id: "com.crabbyfiles.files".into(),
                from_version: None,
                to_version: v("0.1.4"),
                sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
                size_bytes: bytes.len() as u64,
            }],
        };
        std::fs::write(install_batch_txn_path(&dir), txn.encode()).unwrap();
        let app = App::with_home(suite::theme_for(ThemeKind::Dark), dir.clone());
        assert!(
            app.status.contains("install batch recovery"),
            "{}",
            app.status
        );
        assert_eq!(
            app.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|x| x.raw.as_str()),
            Some("0.1.4")
        );
        assert!(!install_batch_txn_path(&dir).exists());

        // Two pending journals: recover none, keep both, say so.
        std::fs::write(install_batch_txn_path(&dir), txn.encode()).unwrap();
        std::fs::write(uninstall_txn_path(&dir), "pending\n").unwrap();
        let app = App::with_home(suite::theme_for(ThemeKind::Glass), dir.clone());
        assert!(
            app.status.contains("multiple pending journals"),
            "{}",
            app.status
        );
        assert!(install_batch_txn_path(&dir).exists());
        assert!(uninstall_txn_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_policy_actions_persist_and_gate_offers() {
        let dir = std::env::temp_dir().join(format!("crabby-store-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v = |s: &str| Version::parse(s).unwrap();
        // Preview: policy mutates in memory, creates no state file.
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.selected = "com.crabbyfiles.files".into();
        app.pin_selected();
        assert_eq!(app.state.pinned["com.crabbyfiles.files"], v("0.1.3"));
        assert!(
            !state_path(&dir).exists(),
            "preview policy must not persist"
        );
        assert!(app.status.contains("preview only"), "{}", app.status);

        // Persisted: pin/skip/hold round-trip through the file and
        // gate verified offers with honest decision labels.
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.task-manager", v("0.1.2"), 100);
        save_state(&dir, &state).unwrap();
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.selected = "com.crabbyfiles.files".into();
        app.pin_selected();
        app.selected = "com.crabbyfiles.task-manager".into();
        let _ = app.store.apply(
            "com.crabbyfiles.task-manager",
            StoreEvent::UpdateFound {
                available: v("0.1.3"),
            },
        );
        app.skip_selected_offer();
        let loaded = load_state(&dir).unwrap().unwrap();
        assert_eq!(loaded.pinned["com.crabbyfiles.files"], v("0.1.3"));
        assert_eq!(loaded.skipped["com.crabbyfiles.task-manager"], v("0.1.3"));

        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: Vec::new(),
        };
        let offer = |id: &str, from: &str, to: &str| UpdateOffer {
            app_id: id.into(),
            installed: v(from),
            available: v(to),
            size_bytes: 1,
            release_notes: String::new(),
            delta_size_bytes: None,
            security_floor: None,
            installed_revocation: None,
        };
        let offers = vec![
            offer("com.crabbyfiles.files", "0.1.3", "0.1.4"),
            offer("com.crabbyfiles.task-manager", "0.1.2", "0.1.3"),
            offer("com.crabbyfiles.task-manager", "0.1.2", "0.1.4"),
        ];
        let (offered, held) = app.policy_filtered_offers(&manifest, &offers, 1_000);
        assert_eq!(offered.len(), 1, "later version past the skip is offered");
        assert_eq!(offered[0].available, v("0.1.4"));
        assert_eq!(held.len(), 2);
        assert!(held[0].1.label().contains("Pinned at v0.1.3"));
        assert!(held[1].1.label().contains("skipped"));

        // Hold gates everything, then clears; both persist.
        app.toggle_hold();
        assert!(load_state(&dir).unwrap().unwrap().hold_active(now_unix()));
        let (offered, held) = app.policy_filtered_offers(&manifest, &offers, now_unix());
        assert!(offered.is_empty() && held.len() == 3);
        let lines = app.channel_lines();
        assert!(
            lines.iter().any(|l| l.contains("pinned at v0.1.3")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("all updates held")),
            "{lines:?}"
        );
        app.clear_policy();
        let loaded = load_state(&dir).unwrap().unwrap();
        assert!(loaded.pinned.is_empty() && loaded.skipped.is_empty());
        assert_eq!(loaded.hold_until_unix, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_demo_refuses_changes_and_shows_held_decisions() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-policy-demo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_policy_demo();
        let lines = app.channel_lines();
        assert!(
            lines.iter().any(|l| l.contains("Pinned at v0.1.3")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("all updates held")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Preview/demo: policy")),
            "{lines:?}"
        );
        app.clear_policy();
        assert!(!app.state.pinned.is_empty(), "demo clear must refuse");
        assert!(app.status.contains("disabled"), "{}", app.status);
        assert!(!state_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollout_demo_defers_outside_wave_and_refuses_changes() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-rollout-demo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_rollout_demo();
        // Fixed demo id: Files bucket 69 is outside the 65%
        // wave, Task Manager bucket 61 is inside it.
        assert_eq!(
            rollout_bucket("com.crabbyfiles.files", "demo-device-0001"),
            69
        );
        assert_eq!(
            rollout_bucket("com.crabbyfiles.task-manager", "demo-device-0001"),
            61
        );
        let lines = app.channel_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Staged rollout: wave 65%") && l.contains("bucket 69")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("com.crabbyfiles.files v0.1.4")
                    && l.contains("Staged rollout (65% of devices so far)")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("com.crabbyfiles.task-manager v0.1.3")
                    && l.contains("Update available")),
            "{lines:?}"
        );
        let manifest = app.remote_manifest.clone().unwrap();
        let offers = check_updates(
            &[
                (
                    "com.crabbyfiles.files".into(),
                    Version::parse("0.1.3").unwrap(),
                ),
                (
                    "com.crabbyfiles.task-manager".into(),
                    Version::parse("0.1.2").unwrap(),
                ),
            ],
            &manifest,
        );
        let (offered, held) = app.policy_filtered_offers(&manifest, &offers, now_unix());
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].app_id, "com.crabbyfiles.task-manager");
        assert_eq!(held.len(), 1);
        assert!(matches!(
            held[0].1,
            OfferDecision::DeferredRollout {
                bucket: 69,
                percent: 65
            }
        ));
        app.clear_policy();
        assert!(app.status.contains("disabled"), "{}", app.status);
        assert!(
            !state_path(&dir).exists(),
            "rollout demo must never persist (incl. its device id)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_demo_offers_below_floor_despite_pin_hold_wave() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-security-demo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_security_demo();
        let lines = app.channel_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("com.crabbyfiles.files v0.1.4")
                    && l.contains("Security update required")
                    && l.contains("below the v0.1.3 floor")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("com.crabbyfiles.task-manager v0.1.3")
                    && l.contains("Updates held")),
            "{lines:?}"
        );
        let manifest = app.remote_manifest.clone().unwrap();
        let offers = check_updates(
            &[
                (
                    "com.crabbyfiles.files".into(),
                    Version::parse("0.1.2").unwrap(),
                ),
                (
                    "com.crabbyfiles.task-manager".into(),
                    Version::parse("0.1.2").unwrap(),
                ),
            ],
            &manifest,
        );
        let (offered, held) = app.policy_filtered_offers(&manifest, &offers, now_unix());
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].app_id, "com.crabbyfiles.files");
        assert!(offered[0].below_security_floor());
        assert_eq!(held.len(), 1);
        assert!(matches!(held[0].1, OfferDecision::Held { .. }));
        app.clear_policy();
        assert!(app.status.contains("disabled"), "{}", app.status);
        assert!(!state_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollout_wave_generates_and_persists_device_id_once() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-rollout-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        save_state(&dir, &state).unwrap();
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert_eq!(app.state.device_id, None);
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: Vec::new(),
        };
        let offers = vec![UpdateOffer {
            app_id: "com.crabbyfiles.files".into(),
            installed: v("0.1.3"),
            available: v("0.1.4"),
            size_bytes: 1,
            release_notes: String::new(),
            delta_size_bytes: None,
            security_floor: None,
            installed_revocation: None,
        }];
        let _ = app.policy_filtered_offers(&manifest, &offers, 1_000);
        let first = load_state(&dir).unwrap().unwrap().device_id.unwrap();
        assert!(valid_device_id(&first), "{first}");
        // Same bucket identity on the next launch/check.
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        let _ = app.policy_filtered_offers(&manifest, &offers, 1_000);
        assert_eq!(load_state(&dir).unwrap().unwrap().device_id, Some(first));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rollback_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-rollback-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Persisted app at v0.1.4 with known-good v0.1.3 history and
    /// a (pretend signature-verified, as the gated check would
    /// deliver) manifest listing `entry_version`.
    fn rollback_app(
        dir: &PathBuf,
        entry_version: &str,
        manifest_channel: &str,
        url: String,
        artifact: &[u8],
    ) -> App {
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        save_state(dir, &state).unwrap();
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert!(app.persisted);
        app.remote_manifest = Some(Manifest {
            channel: manifest_channel.into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: v(entry_version),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(artifact)),
                url,
                release_notes: "fixture".into(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        });
        app
    }

    fn serve_once(body: Vec<u8>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        format!("http://{addr}/artifact.bin")
    }

    fn wait_for_status(app: &mut App, needle: &str) {
        for _ in 0..500 {
            app.poll_remote();
            if app.status.contains(needle) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("status never contained {needle:?}; last: {:?}", app.status);
    }

    #[test]
    fn rollback_offer_only_when_planner_eligible_modulo_consent() {
        let dir = rollback_test_dir("gating");
        let artifact = b"crabbyfiles-0.1.3-fixture";
        // No verified manifest: refusal, no controls.
        let mut app = rollback_app(
            &dir,
            "0.1.3",
            "stable",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        app.remote_manifest = None;
        assert!(matches!(
            app.rollback_offer(),
            Some(RollbackOffer::Refused(ref r)) if r.contains("no signature-verified manifest")
        ));
        assert!(rollback_controls(&app, 1180.0, 760.0).is_none());
        // Manifest lists a different version than the known-good
        // target: refused, never fetched from unsigned sources.
        let app = rollback_app(
            &dir,
            "0.1.2",
            "stable",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        assert!(matches!(
            app.rollback_offer(),
            Some(RollbackOffer::Refused(ref r)) if r.contains("not listed in the signed manifest")
        ));
        // Wrong-channel manifest: refused.
        let app = rollback_app(
            &dir,
            "0.1.3",
            "beta",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        assert!(matches!(
            app.rollback_offer(),
            Some(RollbackOffer::Refused(ref r)) if r.contains("beta channel")
        ));
        // Exact target on the accepted channel: offered, with
        // consent controls.
        let app = rollback_app(
            &dir,
            "0.1.3",
            "stable",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        match app.rollback_offer() {
            Some(RollbackOffer::Eligible { from, to, .. }) => {
                assert_eq!(from.raw, "0.1.4");
                assert_eq!(to.raw, "0.1.3");
            }
            other => panic!("expected eligible rollback, got {other:?}"),
        }
        assert!(rollback_controls(&app, 1180.0, 760.0).is_some());
        assert!(app
            .channel_lines()
            .iter()
            .any(|l| l.contains("Rollback available")));
        // Preview (not persisted, not the labeled demo): refused.
        let mut preview = rollback_app(
            &dir,
            "0.1.3",
            "stable",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        preview.persisted = false;
        assert!(matches!(
            preview.rollback_offer(),
            Some(RollbackOffer::Refused(ref r)) if r.contains("preview state only")
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_demo_offers_but_never_executes_or_persists() {
        let dir = rollback_test_dir("demo");
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_rollback_demo();
        assert!(matches!(
            app.rollback_offer(),
            Some(RollbackOffer::Eligible { .. })
        ));
        // Both boxes are checked in the demo, yet execution is a
        // labeled refusal and writes nothing.
        app.execute_rollback();
        assert!(app.status.contains("preview only"), "{}", app.status);
        assert!(app.real_downloading.is_empty());
        assert!(!state_path(&dir).exists());
        assert!(!dir.join("install").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_demo_shows_preflight_but_never_executes_or_persists() {
        let dir = rollback_test_dir("plan-demo");
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_plan_demo();
        assert!(app.view == View::Detail);
        let entry = app.catalog.get("com.crabbyfiles.files").unwrap().clone();
        let state = app.store.state("com.crabbyfiles.files");
        let manifest_entry = app
            .remote_manifest
            .as_ref()
            .and_then(|m| m.entry("com.crabbyfiles.files"));
        let plan = build_install_plan_with_space(
            &entry,
            &state,
            manifest_entry,
            manifest_entry.is_some(),
            available_space_bytes(&app.home.join("stage")),
        );
        assert!(plan.headline.contains("Update"), "{}", plan.headline);
        // 8 MiB artifact: peak is two copies + margin, and the
        // verdict is whatever the real volume probe says (never
        // invented): Enough on the VM, Unknown where unprobeable.
        let space = plan.space.expect("verified size is checked");
        assert_eq!(space.needed(), 2 * 8 * 1024 * 1024 + SPACE_MARGIN_BYTES);
        assert!(plan.steps.iter().any(|s| s.title == "Check disk space"));
        // Pressing Update in the demo is a labeled refusal.
        app.primary_action("com.crabbyfiles.files");
        assert!(app.status.contains("preview only"), "{}", app.status);
        assert!(app.real_downloading.is_empty());
        assert!(!state_path(&dir).exists());
        assert!(!dir.join("install").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_requires_both_acknowledgements_and_cancel_is_safe() {
        let dir = rollback_test_dir("consent");
        let artifact = b"crabbyfiles-0.1.3-fixture";
        let mut app = rollback_app(
            &dir,
            "0.1.3",
            "stable",
            "https://example.invalid/a.bin".into(),
            artifact,
        );
        app.open_channel_dialog();
        // Neither acknowledgement: refused, nothing starts.
        app.execute_rollback();
        assert!(app.status.contains("both"), "{}", app.status);
        assert!(app.real_downloading.is_empty());
        // Confirmation only: still refused for the data risk.
        app.toggle_rollback_consent(false);
        app.execute_rollback();
        assert!(app.status.contains("data-risk"), "{}", app.status);
        assert!(app.real_downloading.is_empty());
        // Cancel discards consent; reopening starts unchecked.
        app.close_channel_dialog();
        assert!(app.rollback_consent.is_none());
        assert!(app.status.contains("cancelled"), "{}", app.status);
        app.open_channel_dialog();
        assert_eq!(
            app.rollback_consent_flags(
                "com.crabbyfiles.files",
                &Version::parse("0.1.4").unwrap(),
                &Version::parse("0.1.3").unwrap(),
            ),
            (false, false)
        );
        // Data-risk only: refused for missing confirmation.
        app.toggle_rollback_consent(true);
        app.execute_rollback();
        assert!(
            app.status.contains("explicit confirmation"),
            "{}",
            app.status
        );
        assert!(app.real_downloading.is_empty());
        // Channel switch also discards collected consent.
        app.toggle_rollback_consent(false);
        app.set_channel(Channel::Beta);
        assert!(app.rollback_consent.is_none());
        // Persisted install never moved.
        let saved = load_state(&dir).unwrap().unwrap();
        assert_eq!(saved.installed["com.crabbyfiles.files"].raw, "0.1.4");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_executes_verified_artifact_and_records_history() {
        let dir = rollback_test_dir("exec");
        let artifact = b"crabbyfiles-0.1.3-fixture-artifact".to_vec();
        let url = serve_once(artifact.clone());
        let mut app = rollback_app(&dir, "0.1.3", "stable", url, &artifact);
        app.open_channel_dialog();
        app.toggle_rollback_consent(false);
        app.toggle_rollback_consent(true);
        app.execute_rollback();
        assert!(app.status.contains("Rolling back"), "{}", app.status);
        assert!(!app.channel_dialog);
        wait_for_status(&mut app, "Rolled back");
        // Verified artifact installed at the exact target version.
        let installed = dir
            .join("install")
            .join("com.crabbyfiles.files")
            .join("0.1.3")
            .join("artifact.bin");
        assert_eq!(std::fs::read(&installed).unwrap(), artifact);
        assert_eq!(
            app.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|v| v.raw.as_str()),
            Some("0.1.3")
        );
        // History persisted: target known-good, leaver not.
        let saved = load_state(&dir).unwrap().unwrap();
        assert_eq!(saved.installed["com.crabbyfiles.files"].raw, "0.1.3");
        let history = &saved.history["com.crabbyfiles.files"];
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version.raw == "0.1.4")
            .all(|r| !r.known_good));
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version.raw == "0.1.3")
            .all(|r| r.known_good));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_hash_failure_keeps_current_version_and_history() {
        let dir = rollback_test_dir("hashfail");
        let artifact = b"crabbyfiles-0.1.3-fixture-artifact".to_vec();
        // Same length, wrong bytes: SHA-256 gate must refuse.
        let wrong = vec![b'x'; artifact.len()];
        let url = serve_once(wrong);
        let mut app = rollback_app(&dir, "0.1.3", "stable", url, &artifact);
        app.open_channel_dialog();
        app.toggle_rollback_consent(false);
        app.toggle_rollback_consent(true);
        app.execute_rollback();
        wait_for_status(&mut app, "Rollback failed");
        assert!(app.status.contains("remains installed"), "{}", app.status);
        assert!(!dir
            .join("install")
            .join("com.crabbyfiles.files")
            .join("0.1.3")
            .join("artifact.bin")
            .exists());
        let saved = load_state(&dir).unwrap().unwrap();
        assert_eq!(saved.installed["com.crabbyfiles.files"].raw, "0.1.4");
        assert_eq!(
            saved.rollback_target("com.crabbyfiles.files").unwrap().raw,
            "0.1.3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_verify_and_two_step_reclaim_keep_current() {
        let dir = rollback_test_dir("library");
        let app_id = "com.crabbyfiles.files";
        let mk = |version: &str, bytes: &[u8]| ManifestEntry {
            app_id: app_id.into(),
            version: Version::parse(version).unwrap(),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url: "artifacts/x.bin".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        };
        for (version, bytes) in [("0.1.3", &b"old"[..]), ("0.1.4", &b"new!"[..])] {
            let e = mk(version, bytes);
            stage_artifact_bytes(&e, bytes, &dir.join("stage"), "test").unwrap();
            install_staged(&dir.join("stage"), &dir.join("install"), &e).unwrap();
        }
        let mut state = StoreState::default();
        state.record_install(app_id, Version::parse("0.1.4").unwrap(), 100);
        save_state(&dir, &state).unwrap();

        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.view = View::Library;
        app.verify_library();
        let audit = app.library_audit.as_ref().unwrap();
        assert_eq!(audit.reclaimable_count(), 1);
        assert_eq!(audit.attention_count(), 0);
        assert!(
            app.status.contains("marker self-consistency only"),
            "{}",
            app.status
        );
        // First reclaim click only arms; nothing is deleted.
        app.reclaim_library_gui();
        assert!(app.reclaim_armed);
        assert!(dir
            .join("install")
            .join(app_id)
            .join("0.1.3/artifact.bin")
            .is_file());
        // Second click executes and re-audits.
        app.reclaim_library_gui();
        assert!(!app.reclaim_armed);
        assert!(app.status.contains("reclaimed"), "{}", app.status);
        assert!(!dir.join("install").join(app_id).join("0.1.3").exists());
        assert!(dir
            .join("install")
            .join(app_id)
            .join("0.1.4/artifact.bin")
            .is_file());
        assert_eq!(app.library_audit.as_ref().unwrap().reclaimable_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn a11y_app(name: &str) -> (App, PathBuf) {
        let dir = rollback_test_dir(name);
        let app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        (app, dir)
    }

    fn drawn(app: &mut App) {
        let text = Text::load();
        let mut fb = Framebuffer::new(1180, 760);
        draw(app, &text, &mut fb, 1180.0, 760.0, 1.0);
    }

    #[test]
    fn keyboard_traversal_activation_mnemonic_and_legacy() {
        let (mut app, dir) = a11y_app("a11y-keys");
        drawn(&mut app);
        // Tab order: search, nav group stop, app group stop,
        // then the per-app action buttons. Disabled status bar
        // and non-selected group members are not Tab stops.
        let mut seen = Vec::new();
        for _ in 0..24 {
            if app.a11y.focused_id() == Some("app-action:com.crabbyfiles.notes") {
                break;
            }
            assert!(app.handle_key(Key::Tab, Modifiers::NONE));
            drawn(&mut app);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
        }
        assert_eq!(
            app.a11y.focused_id(),
            Some("app-action:com.crabbyfiles.notes"),
            "{seen:?}"
        );
        assert!(seen.iter().any(|id| id == "search"), "{seen:?}");
        assert!(seen.iter().any(|id| id == "nav:home"), "{seen:?}");
        assert!(
            seen.iter().any(|id| id == "app:com.crabbyfiles.files"),
            "{seen:?}"
        );
        assert!(!seen.iter().any(|id| id == "status"), "{seen:?}");
        assert!(!seen.iter().any(|id| id == "nav:updates"), "{seen:?}");
        // Shift+Tab moves backwards.
        assert!(app.handle_key(
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            }
        ));
        assert_ne!(
            app.a11y.focused_id(),
            Some("app-action:com.crabbyfiles.notes")
        );
        // The catalog overflows: the scroll control is a Tab
        // stop and Enter on it reveals later apps.
        assert!(app.a11y.focus("scroll-down"));
        for _ in 0..3 {
            assert!(app.handle_key(Key::Enter, Modifiers::NONE));
            drawn(&mut app);
            assert!(app.a11y.focus("scroll-down"));
        }
        assert!(app.scroll_rows > 0);
        assert!(app
            .hits
            .entries()
            .any(|(_, id, _)| id == "app-action:com.crabbyfiles.task-manager"));
        app.scroll_rows = 0;
        drawn(&mut app);
        // Ctrl+F focuses search; Enter there lands on the first
        // app card; arrows select without opening; Enter opens.
        assert!(app.handle_key(
            Key::Char('f'),
            Modifiers {
                ctrl: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("search"));
        assert!(app.handle_key(Key::Enter, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("app:com.crabbyfiles.files"));
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        drawn(&mut app);
        assert_eq!(app.selected, "com.crabbyfiles.browser");
        assert!(app.view == View::Home, "arrow selects, does not open");
        assert!(app.handle_key(Key::Enter, Modifiers::NONE));
        assert!(app.view == View::Detail);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("detail-back"));
        // Escape leaves Detail and returns focus to the card.
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(app.view == View::Home);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("app:com.crabbyfiles.browser"));
        // Nav arrows switch views (selection follows focus);
        // Alt+U opens the channel dialog modally on the current
        // channel radio, arrows switch channel, Escape returns
        // focus to the opener.
        assert!(app.a11y.focus("nav:home"));
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        assert!(app.view == View::Updates);
        drawn(&mut app);
        assert!(app.handle_key(
            Key::Char('u'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert!(app.channel_dialog);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("channel:stable"));
        assert!(app.handle_key(Key::Down, Modifiers::NONE));
        drawn(&mut app);
        assert_eq!(app.channel, Channel::Beta);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.channel_dialog);
        drawn(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("channel-open"));
        // Legacy: Escape clears the search, Backspace edits it.
        app.view = View::Home;
        app.query = "term".into();
        assert!(app.handle_key(Key::Backspace, Modifiers::NONE));
        assert_eq!(app.query, "ter");
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(app.query.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_demo_shows_findings_but_reclaim_never_deletes() {
        let dir = rollback_test_dir("audit-demo");
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.seed_audit_demo();
        assert!(app.view == View::Library);
        let audit = app.library_audit.as_ref().unwrap();
        assert_eq!(audit.reclaimable_count(), 2);
        assert_eq!(audit.attention_count(), 1);
        app.reclaim_library_gui();
        assert!(app.status.contains("disabled in preview"), "{}", app.status);
        assert!(!app.reclaim_armed);
        assert!(!dir.join("install").exists());
        assert!(!state_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_modal_containment() {
        for state in ["home", "detail", "updates", "channel", "rollback"] {
            let (mut app, dir) = a11y_app(&format!("a11y-tree-{state}"));
            match state {
                "detail" => app.view = View::Detail,
                "updates" => app.view = View::Updates,
                "channel" => {
                    app.view = View::Updates;
                    app.channel_dialog = true;
                }
                "rollback" => app.seed_rollback_demo(),
                _ => {}
            }
            drawn(&mut app);
            // Every control named, ids unique.
            let mut ids = Vec::new();
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "{state}: unnamed {id}");
                assert!(!meta.label.trim().is_empty(), "{state}: {id}");
                assert!(!ids.contains(&id), "{state}: duplicate {id}");
                ids.push(id);
            }
            let (node, issues) = app
                .a11y
                .publish("Crabby Store", Rect::new(0.0, 0.0, 1180.0, 760.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "{state}: {issues:?}"
            );
            let node = node.expect("published tree");
            let role = |id: &str| {
                node.find_by_action_id(id)
                    .map(|n| ui::atspi::AtspiRole::from_role(n.role).name())
            };
            match state {
                "home" => {
                    assert_eq!(role("search"), Some("entry"));
                    assert_eq!(role("nav:home"), Some("list item"));
                    assert_eq!(role("app:com.crabbyfiles.files"), Some("list item"));
                    assert_eq!(
                        role("app-action:com.crabbyfiles.browser"),
                        Some("push button")
                    );
                    assert_eq!(role("status"), Some("status bar"));
                    let card = node.find_by_action_id("app:com.crabbyfiles.files").unwrap();
                    assert!(card.state.selected);
                    assert!(card.name.contains("CrabbyFiles"), "{}", card.name);
                    let action = node
                        .find_by_action_id("app-action:com.crabbyfiles.browser")
                        .unwrap();
                    assert_eq!(action.name, "Get Crabby Browser");
                }
                "detail" => {
                    assert_eq!(role("detail-back"), Some("push button"));
                    // CrabbyFiles is installed in the preview seed.
                    assert_eq!(role("detail-uninstall"), Some("push button"));
                    assert!(node.find_by_action_id("detail-summary").is_some());
                }
                "updates" => {
                    assert_eq!(role("check-updates"), Some("push button"));
                    assert_eq!(role("channel-open"), Some("push button"));
                }
                "channel" => {
                    assert_eq!(role("channel-dialog"), Some("dialog"));
                    assert_eq!(role("channel:stable"), Some("radio button"));
                    assert!(
                        node.find_by_action_id("channel:stable")
                            .unwrap()
                            .state
                            .checked
                    );
                    // Modal: background controls are not registered.
                    assert!(node.find_by_action_id("search").is_none());
                    assert!(node.find_by_action_id("check-updates").is_none());
                }
                _ => {
                    assert_eq!(role("channel-dialog"), Some("dialog"));
                    assert_eq!(role("rollback-confirm"), Some("check box"));
                    assert_eq!(role("rollback-data"), Some("check box"));
                    assert!(
                        node.find_by_action_id("rollback-confirm")
                            .unwrap()
                            .state
                            .checked
                    );
                    assert!(node.find_by_action_id("search").is_none());
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn policy_buttons_registered_and_activate() {
        // Round-11 policy row inside the modal channel dialog:
        // named, unique, and routed through `activate`.
        let (mut app, dir) = a11y_app("a11y-policy");
        app.view = View::Updates;
        app.channel_dialog = true;
        drawn(&mut app);
        for id in ["policy-pin", "policy-skip", "policy-hold", "policy-clear"] {
            let meta = app
                .hits
                .entries()
                .find(|(_, hit_id, _)| *hit_id == id)
                .map(|(_, _, meta)| meta.clone())
                .unwrap_or_else(|| panic!("{id} registered"));
            assert!(!meta.label.trim().is_empty() && meta.label != id, "{id}");
        }
        // Hold toggles through the single activation path and
        // persists (not a demo app).
        app.activate("policy-hold");
        assert!(app.state.hold_active(now_unix()), "{}", app.status);
        app.activate("policy-clear");
        assert!(!app.state.hold_active(now_unix()), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn at_commands_route_through_activation() {
        let (mut app, dir) = a11y_app("a11y-commands");
        drawn(&mut app);
        // Selection on Suite apps selects that app, no detail.
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Suite apps".into(),
            index: 1,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.selected, "com.crabbyfiles.browser");
        assert!(app.view == View::Home);
        // Focus on a nav item switches to that view.
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "nav:library".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.view == View::Library);
        drawn(&mut app);
        // EditableText on search sets the query and goes Home.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search".into(),
            text: "terminal".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.query, "terminal");
        assert!(app.view == View::Home);
        drawn(&mut app);
        // Activate on the filtered card opens its detail;
        // disabled Activate (status bar) is refused.
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "status".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.view == View::Home);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "app:com.crabbyfiles.terminal".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.view == View::Detail);
        assert_eq!(app.selected, "com.crabbyfiles.terminal");
        assert!(!app.poll_a11y_commands(), "queue drained");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_verify_reclaim_registered_and_activate_via_a11y() {
        // Round 6-10 Library surface must survive the a11y
        // registry click path: both buttons registered with
        // names, audit summary labelled, activation routed.
        let (mut app, dir) = a11y_app("a11y-library");
        app.view = View::Library;
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"verify-library"), "{ids:?}");
        assert!(ids.contains(&"reclaim-library"), "{ids:?}");
        assert!(ids.contains(&"nav:library"), "{ids:?}");
        app.activate("verify-library");
        assert!(app.library_audit.is_some());
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"library-audit"), "{ids:?}");
        // Reclaim with nothing reclaimable is an honest no-op
        // status, never a deletion.
        app.activate("reclaim-library");
        assert!(!app.reclaim_armed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_portability_export_preview_apply_gui() {
        let (mut app, dir) = a11y_app("portability");
        app.view = View::Library;
        drawn(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        for id in [
            "portability-export",
            "portability-import",
            "portability-apply",
        ] {
            assert!(ids.contains(&id), "{id} in {ids:?}");
        }
        // Apply without a preview refuses.
        app.activate("portability-apply");
        assert!(
            app.status.contains("Preview an import first"),
            "{}",
            app.status
        );
        // Export writes the bundle; a second export never overwrites.
        app.activate("portability-export");
        assert!(app.bundle_path().exists(), "{}", app.status);
        app.activate("portability-export");
        assert!(
            dir.join("store-state-bundle-1.txt").exists(),
            "{}",
            app.status
        );
        // Preview of our own bundle is a no-op and does not arm apply.
        app.activate("portability-import");
        assert!(!app.import_armed, "{}", app.status);
        assert!(app.status.contains("nothing to change"), "{}", app.status);
        // A bundle naming an installed app previews, arms, applies.
        let mut other = app.state.clone();
        other.installed.insert(
            "com.crabbyfiles.files".into(),
            Version::parse("9.9.9").unwrap(),
        );
        std::fs::write(app.bundle_path(), export_state(&other, now_unix())).unwrap();
        app.activate("portability-import");
        assert!(app.import_armed, "{}", app.status);
        app.activate("portability-apply");
        assert!(!app.import_armed);
        assert_eq!(
            app.state
                .installed
                .get("com.crabbyfiles.files")
                .map(|v| v.raw.as_str()),
            Some("9.9.9"),
            "{}",
            app.status
        );
        let saved = load_state(&dir).unwrap().expect("state saved");
        assert!(saved.installed.contains_key("com.crabbyfiles.files"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_scrolls_and_category_filters() {
        let (mut app, _home) = a11y_app("scroll");
        // Whole catalog does not fit one screen; layout windows it
        // and scroll controls appear.
        let lay = layout(&app, 1180.0, 760.0);
        assert!(lay.cards.len() < app.catalog.apps.len());
        assert!(lay.scroll_down.is_some());
        assert_eq!(lay.scroll_range.2, app.catalog.apps.len());
        app.scroll_by(10);
        let lay = layout(&app, 1180.0, 760.0);
        assert_eq!(lay.scroll_range.1, lay.scroll_range.2);
        app.activate("category:system");
        assert_eq!(app.category, Some(Category::System));
        assert!(app.visible().iter().all(|a| a.category == Category::System));
        assert_eq!(app.scroll_rows, 0);
        app.set_query("x".repeat(500));
        assert_eq!(app.query.chars().count(), 128);
    }

    #[test]
    fn leap6_resolve_install_specs_and_format() {
        let args: Vec<String> = [
            "--resolve-install",
            "--request",
            "app",
            "--depends",
            "app:lib@2.0.0",
            "--depends",
            "app:util",
            "--depends",
            "lib:core",
            "--conflicts",
            "app:legacy",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let rows = parse_relation_specs(&args).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].app_id, "app");
        assert_eq!(rows[0].depends_on.len(), 2);
        assert_eq!(
            rows[0].depends_on[0].min_version.as_ref().unwrap().raw,
            "2.0.0"
        );
        assert_eq!(rows[0].conflicts_with, vec!["legacy".to_string()]);
        assert_eq!(rows[1].depends_on[0].app_id, "core");
        // Malformed specs refuse, never guess.
        for bad in [
            vec!["--depends", "app"],
            vec!["--depends", "app:lib@banana"],
            vec!["--depends", ":lib"],
            vec!["--conflicts", "app:"],
            vec!["--conflicts", "app:a:b"],
            vec!["--depends"],
        ] {
            let args: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_relation_specs(&args).is_err(), "{bad:?}");
        }
        let plan = resolve_install(
            &["app".to_string()],
            &rows,
            &[],
            &[("lib".to_string(), Version::parse("2.1.0").unwrap())],
        );
        let lines = format_resolution_plan(&plan, Some(0));
        assert!(lines.iter().any(|l| l.starts_with("blocked:")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("plan only")), "{lines:?}");
        assert!(HELP.contains("--resolve-install"));
        assert!(HELP.contains("--range-depends"));
        let args: Vec<String> = [
            "--range-depends",
            "app:lib:required:^1.0.0",
            "--opt-in",
            "themes",
            "--budget-bytes",
            "1000",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (ranged, policy) = parse_ranged_specs(&args).unwrap();
        assert_eq!(ranged.len(), 1);
        assert_eq!(ranged[0].kind, RelationKind::Required);
        assert!(policy.opt_in.contains("themes"));
        assert_eq!(policy.max_download_bytes, Some(1000));
        assert!(
            parse_ranged_specs(&["--range-depends".into(), "app:lib:wanted:*".into()]).is_err()
        );
        assert!(
            parse_ranged_specs(&["--range-depends".into(), "app:lib:required:bogus!!".into()])
                .is_err()
        );
    }

    #[test]
    fn leap15_offline_bundle_present_specs_and_format() {
        let hash = "a".repeat(64);
        let spec = format!("com.example.app:2.0.0:1234:{hash}");
        let present = parse_present_spec(&spec).unwrap();
        assert_eq!(present.app_id, "com.example.app");
        assert_eq!(present.size_bytes, 1234);
        for bad in [
            "com.example.app:2.0.0:1234:short".to_string(),
            "com.example.app:banana:1234:".to_string() + &hash,
            ":2.0.0:1234:".to_string() + &hash,
            "com.example.app:2.0.0:many:".to_string() + &hash,
            "com.example.app:2.0.0:1234".to_string(),
        ] {
            assert!(parse_present_spec(&bad).is_err(), "{bad:?}");
        }
        let plan = plan_offline_bundle(
            &["com.example.app".to_string()],
            &[],
            &[ManifestEntry {
                app_id: "com.example.app".into(),
                version: Version::parse("2.0.0").unwrap(),
                size_bytes: 1234,
                sha256_hex: hash.clone(),
                url: "https://example.invalid/app.zip".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
            &[],
            Some(1_800_000_000 - 86_400),
            &BundlePolicy::default(),
            1_800_000_000,
        )
        .unwrap();
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let lines = format_offline_bundle(&plan);
        assert!(lines.iter().any(|l| l.contains("sha256")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("plan only")), "{lines:?}");
        assert!(verify_bundle_contents(&plan, &[present]).unwrap().complete);
        assert!(HELP.contains("--offline-bundle"));
        // Orphan bundle flags refuse instead of opening the GUI.
        for args in [
            vec!["--present".to_string(), spec.clone()],
            vec!["--volume-bytes".to_string(), "100".to_string()],
            vec!["--purpose".to_string(), "fresh".to_string()],
        ] {
            assert_eq!(run_cli(&args), Some(1), "{args:?}");
        }
        // GUI detail row is honest without a verified manifest.
        let app = App::with_home(
            suite::theme_for(ThemeKind::Light),
            std::env::temp_dir().join("crabby-store-bundle-detail-test"),
        );
        assert!(
            offline_bundle_detail(&app, "com.example.app").contains("signature-verified"),
            "{}",
            offline_bundle_detail(&app, "com.example.app")
        );
    }

    #[test]
    fn gui_recovers_interrupted_install_and_refuses_pending_journal() {
        let dir = std::env::temp_dir().join(format!("crabby-store-gui-txn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = |s: &str| Version::parse(s).unwrap();
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        save_state(&dir, &state).unwrap();
        // Crash after the verified artifact landed, before the
        // state save: journal + artifact, state still 0.1.3.
        let bytes = b"new-bytes";
        begin_install(
            &dir,
            &InstallTxn {
                app_id: "com.crabbyfiles.files".into(),
                from_version: Some(v("0.1.3")),
                to_version: v("0.1.4"),
                sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
                size_bytes: bytes.len() as u64,
                started_unix: 200,
            },
        )
        .unwrap();
        let artifact_dir = dir.join("install/com.crabbyfiles.files/0.1.4");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        std::fs::write(artifact_dir.join("artifact.bin"), bytes).unwrap();
        // GUI load recovers: rolls forward, records, clears.
        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        assert!(
            app.status.contains("recovered interrupted install"),
            "{}",
            app.status
        );
        assert_eq!(
            app.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|x| x.raw.as_str()),
            Some("0.1.4")
        );
        assert_eq!(
            load_state(&dir).unwrap().unwrap().installed["com.crabbyfiles.files"],
            v("0.1.4")
        );
        assert!(pending_txn(&dir).unwrap().is_none());
        // A pending (unresolved) journal refuses a new verified
        // install at begin time; nothing downloads.
        begin_install(
            &dir,
            &InstallTxn {
                app_id: "com.crabbyfiles.files".into(),
                from_version: Some(v("0.1.4")),
                to_version: v("0.1.5"),
                sha256_hex: hex_encode(&foundation::crypto::sha256(b"next")),
                size_bytes: 4,
                started_unix: 300,
            },
        )
        .unwrap();
        let entry = ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: v("0.1.6"),
            size_bytes: 4,
            sha256_hex: hex_encode(&foundation::crypto::sha256(b"next")),
            url: "https://example.invalid/files.bin".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        };
        assert!(!app.start_verified_download(entry, DownloadKind::Install));
        assert!(app.status.contains("already pending"), "{}", app.status);
        assert!(app.real_downloading.is_empty());
        assert!(pending_txn(&dir).unwrap().is_some(), "journal preserved");
        // Abort path used on failure/cancel clears it (nothing
        // landed for 0.1.5).
        let note = app.abort_or_recover("com.crabbyfiles.files", Some(&v("0.1.5")));
        assert!(note.is_empty(), "{note}");
        assert!(pending_txn(&dir).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn leap26_batch_dialog_install_uninstall_recovery_and_demo_refusal() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-batch-dialog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = |s: &str| Version::parse(s).unwrap();
        let bytes: &[u8] = b"files-batch-bytes";
        let artifact = dir.join("files.bin");
        std::fs::write(&artifact, bytes).unwrap();
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: v("0.1.4"),
                size_bytes: bytes.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
                url: "https://example.invalid/files.bin".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        };
        let signed = SignedManifest::sign(manifest, &TEST_SEED).unwrap();
        let manifest_path = dir.join("manifest.txt");
        std::fs::write(&manifest_path, signed.to_text()).unwrap();
        let pubkey = hex_encode(&foundation::verify::ed25519_public_key(&TEST_SEED));

        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut app = App::with_home(suite::theme_for(kind), dir.clone());
            app.view = View::Updates;
            drawn(&mut app);
            assert!(app.hits.entries().any(|(_, id, _)| id == "batch-open"));
            app.activate("batch-open");
            drawn(&mut app);
            assert!(app.hits.entries().any(|(_, id, _)| id == "batch-apps"));
            assert!(!app.hits.entries().any(|(_, id, _)| id == "check-updates"));
            app.activate("batch-close");
            app.view = View::Library;
            drawn(&mut app);
            assert!(app.hits.entries().any(|(_, id, _)| id == "batch-open"));
        }

        let mut app = App::with_home(suite::theme_for(ThemeKind::Light), dir.clone());
        app.view = View::Updates;
        app.activate("batch-open");
        app.set_batch_field("batch-apps", "com.crabbyfiles.files".into());
        app.set_batch_field(
            "batch-manifest",
            manifest_path.to_string_lossy().into_owned(),
        );
        app.set_batch_field("batch-pubkey", pubkey.clone());
        app.set_batch_field(
            "batch-artifacts",
            format!("com.crabbyfiles.files={}", artifact.display()),
        );
        app.activate("batch-plan");
        assert!(app.status.contains("plan only"), "{}", app.status);
        assert!(!state_path(&dir).exists(), "plan writes nothing");
        app.activate("batch-execute");
        assert!(app.batch_pending.is_some(), "{}", app.status);
        assert!(!state_path(&dir).exists(), "first press only arms");
        // Editing cancels confirmation.
        app.set_batch_field("batch-apps", "com.crabbyfiles.files".into());
        assert!(app.batch_pending.is_none());
        app.activate("batch-execute");
        app.activate("batch-execute");
        assert!(
            app.status.contains("installed com.crabbyfiles.files"),
            "{}",
            app.status
        );
        assert_eq!(
            app.store
                .state("com.crabbyfiles.files")
                .installed_version()
                .map(|x| x.raw.as_str()),
            Some("0.1.4")
        );
        assert!(dir
            .join("install/com.crabbyfiles.files/0.1.4/artifact.bin")
            .is_file());

        // Uninstall mode hides artifacts, plan writes nothing,
        // confirm removes artifact + record and resyncs GUI.
        app.activate("batch-mode:uninstall");
        drawn(&mut app);
        assert!(!app.hits.entries().any(|(_, id, _)| id == "batch-artifacts"));
        app.activate("batch-plan");
        assert!(app.status.contains("uninstall plan"), "{}", app.status);
        assert!(load_state(&dir)
            .unwrap()
            .unwrap()
            .installed
            .contains_key("com.crabbyfiles.files"));
        app.activate("batch-execute");
        assert!(app.batch_pending.is_some(), "{}", app.status);
        app.activate("batch-execute");
        assert!(
            app.status.contains("removed com.crabbyfiles.files"),
            "{}",
            app.status
        );
        assert_eq!(
            app.store.state("com.crabbyfiles.files"),
            InstallState::NotInstalled
        );
        assert!(load_state(&dir).unwrap().unwrap().installed.is_empty());

        // One pending journal is surfaced and explicitly
        // recovered; plan refuses while it is pending.
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 100);
        save_state(&dir, &state).unwrap();
        let artifact_dir = dir.join("install/com.crabbyfiles.files/0.1.4");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        std::fs::write(artifact_dir.join("artifact.bin"), bytes).unwrap();
        let txn = UninstallTxn {
            started_unix: 200,
            removals: vec![("com.crabbyfiles.files".into(), v("0.1.4"))],
        };
        std::fs::write(uninstall_txn_path(&dir), txn.encode()).unwrap();
        app.activate("batch-plan");
        assert!(app.status.contains("pending journal"), "{}", app.status);
        assert!(app.batch_pending.is_none());
        app.activate("batch-recover");
        assert!(app.status.contains("Journal recovery"), "{}", app.status);
        assert!(!uninstall_txn_path(&dir).exists());
        assert!(load_state(&dir).unwrap().unwrap().installed.is_empty());

        // Multiple journals: recover none, keep both.
        std::fs::write(uninstall_txn_path(&dir), txn.encode()).unwrap();
        std::fs::write(install_batch_txn_path(&dir), "pending\n").unwrap();
        app.activate("batch-recover");
        assert!(
            app.status.contains("multiple pending journals"),
            "{}",
            app.status
        );
        assert!(uninstall_txn_path(&dir).exists());
        assert!(install_batch_txn_path(&dir).exists());
        let _ = std::fs::remove_file(uninstall_txn_path(&dir));
        let _ = std::fs::remove_file(install_batch_txn_path(&dir));

        // Demo fixture refuses execution/recovery, persists none.
        let demo_dir = dir.join("demo-home");
        let mut demo = App::with_home(suite::theme_for(ThemeKind::Glass), demo_dir.clone());
        demo.seed_batch_demo();
        drawn(&mut demo);
        assert!(demo.hits.entries().any(|(_, id, _)| id == "batch-execute"));
        demo.activate("batch-execute");
        assert!(demo.status.contains("preview only"), "{}", demo.status);
        demo.activate("batch-recover");
        assert!(demo.status.contains("preview only"), "{}", demo.status);
        assert!(!state_path(&demo_dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_conditions_dialog_wiring() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.view = View::Updates;
        app.activate("host-open");
        assert!(app.host_dialog);
        assert!(app.host_probe.is_some());
        let lines = app.host_lines();
        assert!(lines[0].starts_with("host conditions:"), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("unknown")),
            "unknowns named, never guessed: {lines:?}"
        );
        // Modal registration: only host controls.
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"host-refresh"), "{ids:?}");
        assert!(ids.contains(&"host-close"), "{ids:?}");
        assert!(!ids.contains(&"check-updates"), "modal: {ids:?}");
        // Refresh re-probes; Esc closes back to Updates.
        app.activate("host-refresh");
        assert!(app.host_dialog && app.host_probe.is_some());
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.host_dialog);
        assert!(matches!(app.view, View::Updates));
    }
    #[test]
    fn artifact_picker_verify_confirm_installs_local_file() {
        let (mut app, dir) = a11y_app("artifact-picker");
        std::fs::create_dir_all(&dir).unwrap();
        let v = |s: &str| Version::parse(s).unwrap();
        let artifact = b"crabbyfiles-local-artifact-bytes".to_vec();
        let file = dir.join("files-0.1.4.bin");
        std::fs::write(&file, &artifact).unwrap();
        app.view = View::Detail;
        app.selected = "com.crabbyfiles.files".into();
        app.state
            .installed
            .insert("com.crabbyfiles.files".into(), v("0.1.3"));
        app.store.set_installed("com.crabbyfiles.files", v("0.1.3"));
        app.remote_manifest = Some(Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-19T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "com.crabbyfiles.files".into(),
                version: v("0.1.4"),
                size_bytes: artifact.len() as u64,
                sha256_hex: hex_encode(&foundation::crypto::sha256(&artifact)),
                url: "https://example.invalid/files.bin".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        });
        drawn(&mut app);
        assert!(app.hits.entries().any(|(_, id, _)| id == "artifact-open"));
        app.activate("artifact-open");
        assert!(app.artifact_dialog);
        // Wrong file: size/hash refusal, confirm stays disarmed.
        let wrong = dir.join("wrong.bin");
        std::fs::write(&wrong, b"nope").unwrap();
        app.artifact_path = wrong.display().to_string();
        app.activate("artifact-verify");
        assert!(app.artifact_pending.is_none(), "{}", app.status);
        assert!(app.status.contains("refused"), "{}", app.status);
        // Right file verifies and arms confirm; modal registry.
        app.artifact_path = file.display().to_string();
        app.activate("artifact-verify");
        assert!(app.artifact_pending.is_some(), "{}", app.status);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"artifact-path"), "{ids:?}");
        assert!(ids.contains(&"artifact-confirm"), "{ids:?}");
        assert!(!ids.contains(&"detail-action"), "modal: {ids:?}");
        // Confirm installs through the journaled path.
        app.activate("artifact-confirm");
        assert!(!app.artifact_dialog, "{}", app.status);
        for _ in 0..200 {
            app.tick(0.01);
            if app.real_downloading.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(app.real_downloading.is_empty(), "{}", app.status);
        assert_eq!(
            app.state.installed.get("com.crabbyfiles.files"),
            Some(&v("0.1.4")),
            "{}",
            app.status
        );
        let installed = dir.join("install/com.crabbyfiles.files/0.1.4/artifact.bin");
        assert_eq!(std::fs::read(&installed).unwrap(), artifact);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap31_library_detail_modal_and_demo_reclaim_refusal() {
        let (mut app, dir) = a11y_app("leap31-library");
        app.view = View::Library;
        app.seed_audit_demo();
        app.open_library_dialog();
        assert!(app.library_dialog);
        assert!(app.library_lines().len() > 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"library-dialog"), "{ids:?}");
        assert!(ids.contains(&"library-reclaim"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        // Demo reclaim refuses and deletes nothing.
        app.activate("library-reclaim");
        assert!(app.status.contains("disabled in preview"), "{}", app.status);
        assert!(app.library_audit.as_ref().unwrap().reclaimable_count() > 0);
        app.activate("library-close");
        assert!(!app.library_dialog);
        assert!(!app.reclaim_armed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap32_wishlist_dialog_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap32-wishlist");
        app.seed_wishlist_demo();
        assert!(app.wishlist_dialog);
        assert_eq!(app.wishlist.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"wishlist-dialog"), "{ids:?}");
        assert!(ids.contains(&"wishlist-collection"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        // Demo toggle refuses and persists nothing.
        app.activate("wishlist-toggle:com.crabbyfiles.notes");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!wishlist_path(&dir).exists());
        // Collection cycling is pure UI state.
        app.activate("wishlist-collection");
        assert_eq!(app.wishlist_collection, "Work");
        app.activate("wishlist-close");
        assert!(!app.wishlist_dialog);
        // Real toggle persists to the store home and reloads.
        app.wishlist_demo = false;
        app.wishlist = Wishlist::default();
        app.wishlist_toggle_gui("com.crabbyfiles.notes");
        assert!(app.status.contains("wished in Work"), "{}", app.status);
        let loaded = load_wishlist(&dir).unwrap().unwrap();
        assert_eq!(
            loaded
                .entries
                .get("com.crabbyfiles.notes")
                .map(String::as_str),
            Some("Work")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap33_reviews_and_queue_dialogs_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap33-reviews-queue");
        app.seed_reviews_demo();
        assert!(app.reviews_dialog);
        assert_eq!(app.reviews.entries.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"reviews-dialog"), "{ids:?}");
        assert!(ids.contains(&"reviews-submit"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("reviews-submit");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!reviews_path(&dir).exists());
        app.activate("reviews-approve");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        app.activate("reviews-close");
        assert!(!app.reviews_dialog);
        // Real submit + approve persist.
        app.reviews_demo = false;
        app.reviews = Reviews::default();
        app.reviews_submit_gui();
        assert!(app.status.contains("pending"), "{}", app.status);
        app.reviews_approve_gui();
        assert!(app.status.contains("approved"), "{}", app.status);
        let loaded = load_reviews(&dir).unwrap().unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].state, ReviewState::Approved);

        app.seed_queue_demo();
        assert!(app.queue_dialog);
        assert_eq!(app.queue.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"queue-dialog"), "{ids:?}");
        assert!(ids.contains(&"queue-enqueue"), "{ids:?}");
        app.activate("queue-enqueue");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!queue_path(&dir).exists());
        app.activate("queue-close");
        assert!(!app.queue_dialog);
        app.queue_demo = false;
        app.queue = DownloadQueue::default();
        app.queue_enqueue_gui();
        assert!(app.status.contains("queued"), "{}", app.status);
        let loaded = load_queue(&dir).unwrap().unwrap();
        assert_eq!(loaded.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap34_storage_and_gift_dialogs_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap34-storage-gift");
        app.seed_storage_demo();
        assert!(app.storage_dialog);
        assert_eq!(app.usage.entries.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"storage-dialog"), "{ids:?}");
        assert!(ids.contains(&"storage-plan"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("storage-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!usage_path(&dir).exists());
        app.activate("storage-close");
        assert!(!app.storage_dialog);
        // Real live measure + two-step confirmed clear:
        // cache contents go, user data stays.
        app.storage_demo = false;
        app.usage = StorageUsage::default();
        app.selected = "com.crabbyfiles.notes".into();
        let cache = dir.join("app-storage/com.crabbyfiles.notes/cache");
        let data = dir.join("app-storage/com.crabbyfiles.notes/data");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(cache.join("a.bin"), vec![b'x'; 50]).unwrap();
        std::fs::write(data.join("state.txt"), b"keep").unwrap();
        app.storage_record_gui();
        assert!(app.status.contains("Measured live"), "{}", app.status);
        let loaded = load_usage(&dir).unwrap().unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].clearable(), 50);
        app.storage_plan_gui();
        assert!(app.storage_plan_armed);
        assert!(cache.join("a.bin").exists(), "arming deletes nothing");
        app.storage_plan_gui();
        assert!(!app.storage_plan_armed);
        assert!(app.status.contains("cleared cache/logs"), "{}", app.status);
        assert!(!cache.join("a.bin").exists());
        assert_eq!(std::fs::read(data.join("state.txt")).unwrap(), b"keep");

        app.seed_gift_demo();
        assert!(app.gift_dialog);
        assert_eq!(app.gift_plans.entries.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"gift-dialog"), "{ids:?}");
        assert!(ids.contains(&"gift-validate"), "{ids:?}");
        app.activate("gift-plan");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!gift_path(&dir).exists());
        app.activate("gift-validate");
        assert!(app.status.contains("well-formed"), "{}", app.status);
        app.activate("gift-close");
        assert!(!app.gift_dialog);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap35_sharing_and_bundles_dialogs_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap35-sharing-bundles");
        app.seed_sharing_demo();
        assert!(app.sharing_dialog);
        assert_eq!(app.sharing.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"sharing-dialog"), "{ids:?}");
        assert!(ids.contains(&"sharing-plan"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("sharing-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!sharing_path(&dir).exists());
        app.activate("sharing-close");
        assert!(!app.sharing_dialog);
        // Real record + two-step share plan persist locally.
        app.sharing_demo = false;
        app.sharing = Sharing::default();
        app.sharing_record_gui();
        assert!(app.status.contains("Recorded"), "{}", app.status);
        app.sharing_plan_gui();
        assert!(app.sharing_plan_armed);
        app.sharing_plan_gui();
        assert!(
            app.status.contains("nobody granted access"),
            "{}",
            app.status
        );
        let loaded = load_sharing(&dir).unwrap().unwrap();
        assert_eq!(loaded.entries[0].state, ShareState::SharedOut);

        app.seed_bundles_demo();
        assert!(app.bundles_dialog);
        assert_eq!(app.bundles.bundles.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"bundles-dialog"), "{ids:?}");
        assert!(ids.contains(&"bundles-quote"), "{ids:?}");
        app.activate("bundles-plan");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!bundles_path(&dir).exists());
        app.activate("bundles-quote");
        assert!(app.status.contains("nothing bought"), "{}", app.status);
        app.activate("bundles-close");
        assert!(!app.bundles_dialog);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap36_price_dialog_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap36-price");
        app.seed_price_demo();
        assert!(app.price_dialog);
        assert_eq!(app.price_history.observations.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"price-dialog"), "{ids:?}");
        assert!(ids.contains(&"price-plan"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("price-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!price_history_path(&dir).exists());
        app.activate("price-close");
        assert!(!app.price_dialog);
        // Real record + two-step alert plan persist locally.
        app.price_demo = false;
        app.price_history = PriceHistory::default();
        app.selected = "com.crabbyfiles.notes".into();
        app.price_record_gui();
        assert!(app.status.contains("Recorded"), "{}", app.status);
        app.price_plan_gui();
        assert!(app.price_plan_armed);
        app.price_plan_gui();
        assert!(app.status.contains("nobody notified"), "{}", app.status);
        let loaded = load_price_history(&dir).unwrap().unwrap();
        assert_eq!(loaded.observations.len(), 1);
        assert_eq!(loaded.alerts[0].state, AlertState::Armed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap37_media_dialog_demo_refusal_and_persistence() {
        let (mut app, dir) = a11y_app("leap37-media");
        app.seed_media_demo();
        assert!(app.media_dialog);
        assert_eq!(app.app_detail.media.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"media-dialog"), "{ids:?}");
        assert!(ids.contains(&"media-plan"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("media-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!app_detail_path(&dir).exists());
        app.activate("media-close");
        assert!(!app.media_dialog);
        // Real record + two-step declaration plan persist.
        app.media_demo = false;
        app.app_detail = AppDetail::default();
        app.selected = "com.crabbyfiles.notes".into();
        app.media_record_gui();
        assert!(app.status.contains("Recorded"), "{}", app.status);
        app.media_plan_gui();
        assert!(app.media_plan_armed);
        app.media_plan_gui();
        assert!(app.status.contains("nothing verified"), "{}", app.status);
        let loaded = load_app_detail(&dir).unwrap().unwrap();
        assert_eq!(loaded.media.len(), 1);
        assert_eq!(loaded.privacy[0].category, "telemetry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap38_compat_dialog_demo_refusal_and_verdict() {
        let (mut app, dir) = a11y_app("leap38-compat");
        app.seed_compat_demo();
        assert!(app.compat_dialog);
        assert_eq!(app.compat_book.requirements.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"compat-dialog"), "{ids:?}");
        assert!(ids.contains(&"compat-plan"), "{ids:?}");
        assert!(!ids.contains(&"verify-library"), "modal: {ids:?}");
        app.activate("compat-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!compat_path(&dir).exists());
        app.activate("compat-close");
        assert!(!app.compat_dialog);
        // Real check over recorded facts: two-step verdict.
        app.compat_demo = false;
        app.compat_book = CompatBook::demo();
        app.selected = "com.example.photo-editor".into();
        app.compat_plan_gui();
        assert!(app.compat_plan_armed);
        app.compat_plan_gui();
        assert!(
            app.status.contains("Compatible on recorded facts"),
            "{}",
            app.status
        );
        // Unknown catalog size refuses rather than inventing.
        app.selected = "com.crabbyfiles.notes".into();
        app.compat_record_gui();
        assert!(app.status.contains("unknown"), "{}", app.status);
        assert!(!compat_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[test]
    fn leap47_ratings_histogram_dialog_demo_refuses() {
        let (mut app, dir) = a11y_app("leap47-store");
        app.seed_ratings_histogram_demo();
        assert!(app.ratings_histogram_dialog);
        assert_eq!(app.ratings_histogram_book.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"ratings-hist-dialog"), "{ids:?}");
        app.activate("ratings-hist-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!ratings_histogram_path(&dir).exists());
        app.activate("ratings-hist-close");
        assert!(!app.ratings_histogram_dialog);
        app.ratings_histogram_demo = false;
        app.ratings_histogram_book = RatingsHistogramBook::demo();
        app.ratings_histogram_plan_gui();
        app.ratings_histogram_plan_gui();
        assert!(
            app.status.contains("skewed:")
                || app.status.contains("low-sample:")
                || app.status.contains("stale:"),
            "{}",
            app.status
        );
    }
    #[test]
    fn leap46_download_history_and_developer_dialogs_demo_refuse() {
        let (mut app, dir) = a11y_app("leap46-store");
        app.seed_download_history_demo();
        assert!(app.download_history_dialog);
        assert_eq!(app.download_history_book.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"dl-hist-dialog"), "{ids:?}");
        assert!(ids.contains(&"dl-hist-plan"), "{ids:?}");
        app.activate("dl-hist-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!download_history_path(&dir).exists());
        app.activate("dl-hist-close");
        assert!(!app.download_history_dialog);
        app.download_history_demo = false;
        app.download_history_book = DownloadHistoryBook::demo();
        app.download_history_plan_gui();
        assert!(app.download_history_plan_armed);
        app.download_history_plan_gui();
        assert!(app.status.contains("recent-failure:"), "{}", app.status);
        app.seed_developer_verification_demo();
        assert!(app.developer_verification_dialog);
        assert_eq!(app.developer_verification_book.entries.len(), 5);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"dev-verif-dialog"), "{ids:?}");
        app.activate("dev-verif-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!developer_verification_path(&dir).exists());
        app.activate("dev-verif-close");
        assert!(!app.developer_verification_dialog);
        app.developer_verification_demo = false;
        app.developer_verification_book = DeveloperVerificationBook::demo();
        app.developer_verification_plan_gui();
        app.developer_verification_plan_gui();
        assert!(app.status.contains("unrecorded:"), "{}", app.status);
        // Detail buttons (incl. eighth row) do not overlap
        // each other at 1180/760.
        app.selected = "com.crabbyfiles.files".into();
        app.view = View::Detail;
        for width in [1180.0f32, 760.0] {
            app.sync_a11y(width, 760.0);
            let rects: Vec<(&str, Rect)> = app
                .hits
                .entries()
                .filter(|(_, id, _)| {
                    matches!(
                        *id,
                        "subs-open"
                            | "upd-sched-open"
                            | "family-approvals-open"
                            | "dl-hist-open"
                            | "dev-verif-open"
                    )
                })
                .map(|(rect, id, _)| (id, rect))
                .collect();
            assert_eq!(rects.len(), 5, "width {width}: {rects:?}");
            for (i, (id_a, a)) in rects.iter().enumerate() {
                for (id_b, b) in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "{id_a} overlaps {id_b} at {width}px");
                }
            }
            if width == 1180.0 {
                for (_, r) in &rects {
                    assert!(r.right() <= width, "escapes 1180px: {r:?}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap45_update_scheduling_and_family_dialogs_demo_refuse() {
        let (mut app, dir) = a11y_app("leap45-store");
        app.seed_update_scheduling_demo();
        assert!(app.update_scheduling_dialog);
        assert_eq!(app.update_scheduling_book.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"upd-sched-dialog"), "{ids:?}");
        assert!(ids.contains(&"upd-sched-plan"), "{ids:?}");
        app.activate("upd-sched-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!update_scheduling_path(&dir).exists());
        app.activate("upd-sched-close");
        assert!(!app.update_scheduling_dialog);
        app.update_scheduling_demo = false;
        app.update_scheduling_book = UpdateSchedulingBook::demo();
        app.update_scheduling_plan_gui();
        assert!(app.update_scheduling_plan_armed);
        app.update_scheduling_plan_gui();
        assert!(app.status.contains("overnight-window:"), "{}", app.status);
        app.seed_family_approvals_demo();
        assert!(app.family_approvals_dialog);
        assert_eq!(app.family_approvals_book.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"family-approvals-dialog"), "{ids:?}");
        app.activate("family-approvals-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!family_approvals_path(&dir).exists());
        app.activate("family-approvals-close");
        assert!(!app.family_approvals_dialog);
        app.family_approvals_demo = false;
        app.family_approvals_book = FamilyApprovalsBook::demo();
        app.family_approvals_plan_gui();
        app.family_approvals_plan_gui();
        assert!(app.status.contains("expiring-soon:"), "{}", app.status);
        // Seventh-row detail buttons do not overlap each
        // other or the subscriptions button at 1180/760.
        app.selected = "com.crabbyfiles.files".into();
        app.view = View::Detail;
        for width in [1180.0f32, 760.0] {
            app.sync_a11y(width, 760.0);
            let rects: Vec<(&str, Rect)> = app
                .hits
                .entries()
                .filter(|(_, id, _)| {
                    matches!(
                        *id,
                        "subs-open" | "upd-sched-open" | "family-approvals-open"
                    )
                })
                .map(|(rect, id, _)| (id, rect))
                .collect();
            assert_eq!(rects.len(), 3, "width {width}: {rects:?}");
            for (i, (id_a, a)) in rects.iter().enumerate() {
                for (id_b, b) in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "{id_a} overlaps {id_b} at {width}px");
                }
            }
            if width == 1180.0 {
                for (_, r) in &rects {
                    assert!(r.right() <= width, "escapes 1180px: {r:?}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap44_subscriptions_dialog_demo_refuses_and_verdict() {
        let (mut app, dir) = a11y_app("leap44-subscriptions");
        app.seed_subscriptions_demo();
        assert!(app.subscriptions_dialog);
        assert_eq!(app.subscriptions_book.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"subs-dialog"), "{ids:?}");
        assert!(ids.contains(&"subs-plan"), "{ids:?}");
        app.activate("subs-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!subscriptions_path(&dir).exists());
        app.activate("subs-close");
        assert!(!app.subscriptions_dialog);
        app.subscriptions_demo = false;
        app.subscriptions_book = SubscriptionsBook::demo();
        app.subscriptions_plan_gui();
        assert!(app.subscriptions_plan_armed);
        app.subscriptions_plan_gui();
        assert!(app.status.contains("paid-trial:"), "{}", app.status);
        assert!(!subscriptions_path(&dir).exists());
        // Seventh-row detail button does not overlap the
        // sixth row or escape the window at 1180/760.
        app.selected = "com.crabbyfiles.files".into();
        app.view = View::Detail;
        for width in [1180.0f32, 760.0] {
            app.sync_a11y(width, 760.0);
            let rects: Vec<(&str, Rect)> = app
                .hits
                .entries()
                .filter(|(_, id, _)| {
                    matches!(
                        *id,
                        "responses-open"
                            | "facets-open"
                            | "bundle-depth-open"
                            | "region-open"
                            | "subs-open"
                    )
                })
                .map(|(rect, id, _)| (id, rect))
                .collect();
            assert_eq!(rects.len(), 5, "width {width}: {rects:?}");
            // The pre-existing sixth row is laid out for
            // the 1180px detail column and clips at 760px;
            // the new seventh-row button sits in the first
            // slot so it stays inside at both widths.
            let subs = rects.iter().find(|(id, _)| *id == "subs-open").unwrap().1;
            assert!(
                subs.x() >= 0.0 && subs.right() <= width,
                "subs-open escapes {width}px: {subs:?}"
            );
            for (i, (id_a, a)) in rects.iter().enumerate() {
                if width == 1180.0 {
                    assert!(
                        a.x() >= 0.0 && a.right() <= width,
                        "{id_a} escapes {width}px: {a:?}"
                    );
                }
                for (id_b, b) in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "{id_a} overlaps {id_b} at {width}px");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap43_bundle_depth_and_region_dialogs_demo_refuse_and_verdicts() {
        let (mut app, dir) = a11y_app("leap43-bundle-region");
        app.seed_bundle_depth_demo();
        assert!(app.bundle_depth_dialog);
        assert_eq!(app.bundle_depth_book.entries.len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"bundle-depth-dialog"), "{ids:?}");
        assert!(ids.contains(&"bundle-depth-plan"), "{ids:?}");
        app.activate("bundle-depth-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!bundle_depth_path(&dir).exists());
        app.activate("bundle-depth-close");
        assert!(!app.bundle_depth_dialog);
        app.bundle_depth_demo = false;
        app.bundle_depth_book = BundleDepthBook::demo();
        app.bundle_depth_plan_gui();
        assert!(app.bundle_depth_plan_armed);
        app.bundle_depth_plan_gui();
        assert!(app.status.contains("update-pending:"), "{}", app.status);
        assert!(!bundle_depth_path(&dir).exists());

        app.seed_region_pricing_demo();
        assert!(app.region_pricing_dialog);
        assert_eq!(app.region_pricing_book.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"region-dialog"), "{ids:?}");
        assert!(ids.contains(&"region-plan"), "{ids:?}");
        app.activate("region-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!region_pricing_path(&dir).exists());
        app.activate("region-close");
        assert!(!app.region_pricing_dialog);
        app.region_pricing_demo = false;
        app.region_pricing_book = RegionPricingBook::demo();
        app.region_pricing_plan_gui();
        assert!(app.region_pricing_plan_armed);
        app.region_pricing_plan_gui();
        assert!(app.status.contains("unavailable-priced:"), "{}", app.status);
        assert!(!region_pricing_path(&dir).exists());
        // Detail sixth-row buttons do not overlap.
        app.selected = "com.crabbyfiles.files".into();
        app.view = View::Detail;
        app.sync_a11y(1180.0, 760.0);
        let rects: Vec<(&str, Rect)> = app
            .hits
            .entries()
            .filter(|(_, id, _)| {
                matches!(
                    *id,
                    "responses-open" | "facets-open" | "bundle-depth-open" | "region-open"
                )
            })
            .map(|(rect, id, _)| (id, rect))
            .collect();
        assert_eq!(rects.len(), 4, "{rects:?}");
        for (i, (id_a, a)) in rects.iter().enumerate() {
            for (id_b, b) in &rects[i + 1..] {
                let overlap = a.x() < b.right()
                    && b.x() < a.right()
                    && a.y() < b.bottom()
                    && b.y() < a.bottom();
                assert!(!overlap, "{id_a} overlaps {id_b}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap42_responses_and_facets_dialogs_demo_refuse_and_verdicts() {
        let (mut app, dir) = a11y_app("leap42-responses-facets");
        app.seed_responses_demo();
        assert!(app.responses_dialog);
        assert_eq!(app.responses_book.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"responses-dialog"), "{ids:?}");
        assert!(ids.contains(&"responses-plan"), "{ids:?}");
        app.activate("responses-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!dev_responses_path(&dir).exists());
        app.activate("responses-close");
        assert!(!app.responses_dialog);
        app.responses_demo = false;
        app.responses_book = DevResponsesBook::demo();
        app.responses_plan_gui();
        assert!(app.responses_plan_armed);
        app.responses_plan_gui();
        assert!(app.status.contains("unanswered-low:"), "{}", app.status);
        assert!(!dev_responses_path(&dir).exists());

        app.seed_facets_demo();
        assert!(app.facets_dialog);
        assert_eq!(app.facets_book.entries.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"facets-dialog"), "{ids:?}");
        assert!(ids.contains(&"facets-plan"), "{ids:?}");
        app.activate("facets-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!search_facets_path(&dir).exists());
        app.activate("facets-close");
        assert!(!app.facets_dialog);
        app.facets_demo = false;
        app.facets_book = SearchFacetsBook::demo();
        app.facets_plan_gui();
        assert!(app.facets_plan_armed);
        app.facets_plan_gui();
        assert!(app.status.contains("Facets over 4"), "{}", app.status);
        assert!(!search_facets_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap41_notes_diff_and_grants_dialogs_demo_refuse_and_verdicts() {
        let (mut app, dir) = a11y_app("leap41-notes-grants");
        app.seed_notes_diff_demo();
        assert!(app.notes_diff_dialog);
        assert_eq!(app.notes_diff_book.added().len(), 3);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"notes-diff-dialog"), "{ids:?}");
        assert!(ids.contains(&"notes-diff-plan"), "{ids:?}");
        app.activate("notes-diff-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!update_notes_diff_path(&dir).exists());
        app.activate("notes-diff-close");
        assert!(!app.notes_diff_dialog);
        // Real diff summary: two-step.
        app.notes_diff_demo = false;
        app.notes_diff_book = UpdateNotesDiffBook::demo();
        app.notes_diff_plan_gui();
        assert!(app.notes_diff_plan_armed);
        app.notes_diff_plan_gui();
        assert!(app.status.contains("+3 -2 =1"), "{}", app.status);
        assert!(!update_notes_diff_path(&dir).exists());

        app.seed_grants_demo();
        assert!(app.grants_dialog);
        assert_eq!(app.grants_book.grants.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"grants-dialog"), "{ids:?}");
        assert!(ids.contains(&"grants-plan"), "{ids:?}");
        app.activate("grants-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!sandbox_grants_path(&dir).exists());
        app.activate("grants-close");
        assert!(!app.grants_dialog);
        // Real findings: two-step, pending named first.
        app.grants_demo = false;
        app.grants_book = SandboxGrantsBook::demo();
        app.grants_plan_gui();
        assert!(app.grants_plan_armed);
        app.grants_plan_gui();
        assert!(app.status.contains("sensitive:"), "{}", app.status);
        assert!(!sandbox_grants_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap40_preorder_and_addons_dialogs_demo_refuse_and_verdicts() {
        let (mut app, dir) = a11y_app("leap40-preorder-addons");
        app.seed_preorder_demo();
        assert!(app.preorder_dialog);
        assert_eq!(app.preorder_book.offers.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"preorder-dialog"), "{ids:?}");
        assert!(ids.contains(&"preorder-plan"), "{ids:?}");
        app.activate("preorder-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!preorder_path(&dir).exists());
        app.activate("preorder-close");
        assert!(!app.preorder_dialog);
        // Real release plan over recorded facts: two-step.
        app.preorder_demo = false;
        app.preorder_book = PreorderBook::demo();
        app.selected = "com.example.starforge".into();
        app.preorder_plan_gui();
        assert!(app.preorder_plan_armed);
        app.preorder_plan_gui();
        assert!(app.status.contains("due on release"), "{}", app.status);
        assert!(!preorder_path(&dir).exists());

        app.seed_addons_demo();
        assert!(app.addons_dialog);
        assert_eq!(app.addons_book.addons.len(), 4);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"addons-dialog"), "{ids:?}");
        assert!(ids.contains(&"addons-plan"), "{ids:?}");
        app.activate("addons-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!addons_path(&dir).exists());
        app.activate("addons-close");
        assert!(!app.addons_dialog);
        // Real collection quote: exact missing total.
        app.addons_demo = false;
        app.addons_book = AddonsBook::demo();
        app.selected = "com.example.starforge".into();
        app.addons_plan_gui();
        assert!(app.addons_plan_armed);
        app.addons_plan_gui();
        assert!(
            app.status.contains("Total to complete: USD 39.98"),
            "{}",
            app.status
        );
        assert!(!addons_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap39_editorial_and_parental_dialogs_demo_refuse_and_verdicts() {
        let (mut app, dir) = a11y_app("leap39-editorial-parental");
        app.seed_editorial_demo();
        assert!(app.editorial_dialog);
        assert_eq!(app.editorial_book.collections.len(), 2);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"editorial-dialog"), "{ids:?}");
        assert!(ids.contains(&"editorial-plan"), "{ids:?}");
        app.activate("editorial-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!editorial_path(&dir).exists());
        app.activate("editorial-close");
        assert!(!app.editorial_dialog);
        // Real publish plan over recorded facts: two-step.
        app.editorial_demo = false;
        app.editorial_book = EditorialBook::demo();
        app.editorial_plan_gui();
        assert!(app.editorial_plan_armed);
        app.editorial_plan_gui();
        assert!(app.status.contains("Not ready"), "{}", app.status);
        assert!(!editorial_path(&dir).exists());

        app.seed_parental_demo();
        assert!(app.parental_dialog);
        assert_eq!(app.parental_book.profiles.len(), 1);
        app.sync_a11y(1180.0, 760.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.contains(&"parental-dialog"), "{ids:?}");
        assert!(ids.contains(&"parental-plan"), "{ids:?}");
        app.activate("parental-record");
        assert!(app.status.contains("in-memory only"), "{}", app.status);
        assert!(!parental_path(&dir).exists());
        app.activate("parental-close");
        assert!(!app.parental_dialog);
        // Real gate check: arena is blocked for Family.
        app.parental_demo = false;
        app.parental_book = ParentalBook::demo();
        app.selected = "com.example.arena".into();
        app.parental_plan_gui();
        assert!(app.parental_plan_armed);
        app.parental_plan_gui();
        assert!(app.status.contains("Blocked:"), "{}", app.status);
        assert!(!parental_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof102_bin_id_checks_and_cli_numerics_are_canonical() {
        // The bin id_ok helpers checked only is_control, so a
        // format-spoofed app id ("app<ZWSP>") passed every CLI
        // spec parser and rendered as the real id; CLI byte /
        // epoch counts used bare parse(), accepting "+100" and
        // "0100" as second spellings.
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        assert!(parse_relation_specs(&args(&["--depends", "app\u{200b}:lib"])).is_err());
        assert!(parse_relation_specs(&args(&["--conflicts", "app:lib\u{e0100}"])).is_err());
        assert!(parse_ranged_specs(&args(&[
            "--range-depends",
            "app\u{202e}:lib:required:^1.0.0",
        ]))
        .is_err());
        assert!(parse_ranged_specs(&args(&["--opt-in", "themes\u{2065}"])).is_err());
        assert!(parse_ranged_specs(&args(&["--budget-bytes", "+1000"])).is_err());
        assert!(parse_ranged_specs(&args(&["--budget-bytes", "01000"])).is_err());
        assert!(parse_ranged_specs(&args(&["--budget-bytes", "1000"])).is_ok());
        let hash = "a".repeat(64);
        assert!(parse_present_spec(&format!("com.example.app\u{fe0f}:2.0.0:1234:{hash}")).is_err());
        assert!(parse_present_spec(&format!("com.example.app:2.0.0:+1234:{hash}")).is_err());
        assert!(parse_present_spec(&format!("com.example.app:2.0.0:01234:{hash}")).is_err());
        assert!(parse_present_spec(&format!("com.example.app:2.0.0:1234:{hash}")).is_ok());
        assert!(parse_pending_spec("crabby\u{180b}-files:0.1.3:0.2.0:1000:1:1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:+1000:1:1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:01000:1:1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:1000:1:+1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:1000:1:1700000000:02").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:1000:1:1700000000").is_ok());
        // GUI text sanitizers filtered only is_control: format
        // chars survived into the search query and batch fields.
        let (mut app, _home) = a11y_app("proof102");
        app.set_query("files\u{202e}\u{e0100}".into());
        assert_eq!(app.query, "files");
        app.set_batch_field("batch-apps", "com.example.app\u{200b}".into());
        assert_eq!(app.batch_apps, "com.example.app");
    }

    #[test]
    fn proof107_cli_version_and_hash_spellings_are_canonical() {
        // The inline CLI spec parsers canonicalised byte/epoch
        // counts (proof102) but still accepted Version::parse's
        // lenient spellings ("v1.0.0", padded) and silently
        // lowercased an uppercase --present sha256: second
        // spellings of one recorded version/hash, refused by
        // --installed and the library marker parser.
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        assert!(parse_pending_spec("crabby-files:v0.1.3:0.2.0:1000:1:1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3: v0.2.0:1000:1:1700000000").is_err());
        assert!(parse_pending_spec("crabby-files:0.1.3:0.2.0:1000:1:1700000000").is_ok());
        assert!(parse_relation_specs(&args(&["--depends", "app:lib@v1.0.0"])).is_err());
        assert!(parse_relation_specs(&args(&["--depends", "app:lib@1.0.0"])).is_ok());
        let hash = "a".repeat(64);
        assert!(parse_present_spec(&format!("com.example.app:v2.0.0:1234:{hash}")).is_err());
        assert!(
            parse_present_spec(&format!("com.example.app:2.0.0:1234:{}", "A".repeat(64))).is_err()
        );
        assert!(parse_present_spec(&format!("com.example.app:2.0.0:1234:{hash}")).is_ok());
    }
}
