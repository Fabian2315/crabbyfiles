//! Update-channel + entitlement planner (Leap-12): the pure
//! policy layer that answers "may this install take this update,
//! on this channel, under this entitlement, right now?" before
//! anything is downloaded or installed.
//!
//! The pieces it composes already existed separately and are
//! reused, not duplicated: channel acceptance and the
//! deterministic rollout bucket in [`crate::channels`], version
//! comparison / downgrade guard in [`crate::update_plan`]. What
//! was missing is entitlement — owned / trial / expired /
//! refunded — and its interaction with channels and staged
//! rollout:
//!
//! * **Channel resolution** — from the offers a verified
//!   manifest carries (stable / beta / nightly / custom), pick
//!   the best one the device's channel accepts: a beta device
//!   still takes a newer stable, a stable device never silently
//!   takes beta/nightly, and ties prefer the more stable
//!   channel. **Downgrade protection is absolute in this
//!   planner**: a candidate at or below the installed version
//!   is never an update, whatever channel or entitlement says;
//!   downgrades only ever happen as the explicitly confirmed
//!   rollback planned elsewhere.
//! * **Entitlement state machine** — `None -> Trial -> Owned`,
//!   `Trial -> Expired`, `Owned -> Expired` (subscription end),
//!   `Owned/Trial -> Refunded` (terminal until repurchase),
//!   `Expired -> Owned` (renewal). Invalid transitions are
//!   refused, not coerced: a refunded entitlement cannot be
//!   "renewed" back, an expired trial cannot restart itself.
//! * **Offline grace** — a subscription/trial that ended while
//!   the device could not revalidate keeps working for a bounded
//!   grace window; a server-confirmed expiry (validated *after*
//!   the end) gets no grace, and a refund known locally ends
//!   access immediately, grace or not. Clock rollback cannot
//!   extend anything: evaluation uses
//!   `max(now, last_validated)` as its effective time.
//! * **Version ceiling** — an owned entitlement may cover up to
//!   a version (paid-major model); a candidate past the ceiling
//!   is a paid upgrade, named as such, never silently installed
//!   or silently hidden. Trials do not include nightly unless
//!   policy says so.
//! * **Staged rollout** — deterministic bucket from the local
//!   install id hash ([`crate::channels::rollout_bucket`]),
//!   computed locally, never transmitted (no telemetry). A
//!   partial wave with no install id fails closed. A
//!   security-critical update bypasses the wave (matching the
//!   offer policy) but never bypasses entitlement or the
//!   downgrade guard.
//! * **Bounded audit** — every plan carries bounded,
//!   truncation-marked audit lines; [`EntitlementAudit`] keeps
//!   the newest 512 entries like the agent facades.
//!
//! Pure planning over caller-supplied, already-verified facts:
//! nothing here fetches, charges, downloads, installs, signs,
//! or transmits anything. There is no payment, store-submission
//! or licensing-server code in this slice — the host supplies
//! entitlement facts it obtained through its own channels, and
//! this module only decides and explains. Honest limit: a
//! refund or revocation the device has not yet learned about
//! cannot be enforced offline; grace is bounded precisely so
//! that window stays small.

use std::collections::BTreeSet;

use crate::channels::{rollout_bucket, Channel};
use crate::update_plan::{compare_versions, VersionRelation};
use crate::Version;

/// Most channel offers considered for one app.
pub const MAX_CHANNEL_OFFERS: usize = 64;
/// Most apps in one batch plan.
pub const MAX_ENTITLEMENT_BATCH: usize = 1_000;
/// Longest app / install id treated as legitimate.
pub const MAX_ENTITLEMENT_ID_LEN: usize = 256;
/// Audit entries kept; each detail capped like the facades.
pub const MAX_AUDIT_ENTRIES: usize = 512;
pub const MAX_AUDIT_DETAIL_CHARS: usize = 512;

const DAY: i64 = 86_400;

/// Entitlement lifecycle state for one app on this install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntitlementState {
    None,
    Trial,
    Owned,
    Expired,
    Refunded,
}

impl EntitlementState {
    pub fn label(self) -> &'static str {
        match self {
            EntitlementState::None => "none",
            EntitlementState::Trial => "trial",
            EntitlementState::Owned => "owned",
            EntitlementState::Expired => "expired",
            EntitlementState::Refunded => "refunded",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        // Exact label only: a padded/folded/spoofed token
        // must not mint an entitlement state (above all
        // `Owned`).
        Some(match text {
            "none" => EntitlementState::None,
            "trial" => EntitlementState::Trial,
            "owned" => EntitlementState::Owned,
            "expired" => EntitlementState::Expired,
            "refunded" => EntitlementState::Refunded,
            _ => return None,
        })
    }
}

/// Events that can move an entitlement. The host translates
/// store/payment facts into these; this module owns legality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntitlementEvent {
    StartTrial,
    Purchase,
    Renew,
    Expire,
    Refund,
    /// Publisher/platform revocation (fraud, chargeback):
    /// lands in `Refunded`, the terminal-until-repurchase state.
    Revoke,
}

impl EntitlementEvent {
    pub fn label(self) -> &'static str {
        match self {
            EntitlementEvent::StartTrial => "start trial",
            EntitlementEvent::Purchase => "purchase",
            EntitlementEvent::Renew => "renew",
            EntitlementEvent::Expire => "expire",
            EntitlementEvent::Refund => "refund",
            EntitlementEvent::Revoke => "revoke",
        }
    }
}

/// Apply one event. Invalid transitions are refused with the
/// reason; nothing is coerced (a refunded entitlement must be
/// repurchased, not renewed; an expired trial cannot restart).
pub fn transition(
    state: EntitlementState,
    event: EntitlementEvent,
) -> Result<EntitlementState, String> {
    use EntitlementEvent::*;
    use EntitlementState::*;
    Ok(match (state, event) {
        (None, StartTrial) => Trial,
        (None, Purchase) => Owned,
        (Trial, Purchase) => Owned,
        (Trial, Expire) => Expired,
        (Trial, Refund) | (Trial, Revoke) => Refunded,
        (Owned, Expire) => Expired,
        (Owned, Refund) | (Owned, Revoke) => Refunded,
        (Owned, Renew) => Owned,
        (Expired, Purchase) | (Expired, Renew) => Owned,
        // Repurchase after refund is a fresh purchase.
        (Refunded, Purchase) => Owned,
        _ => {
            return Err(format!(
                "invalid entitlement transition: {} + {}",
                state.label(),
                event.label()
            ))
        }
    })
}

/// Caller-supplied entitlement facts for one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entitlement {
    pub app_id: String,
    pub state: EntitlementState,
    /// Highest version this entitlement covers (paid-major
    /// ceiling). `None` = covers every version.
    pub entitled_max_version: Option<Version>,
    /// Trial/subscription end, when time-boxed.
    pub ends_unix: Option<i64>,
    /// Last time the host successfully validated this
    /// entitlement with its source. Drives offline grace and
    /// the anti-clock-rollback effective time.
    pub last_validated_unix: Option<i64>,
}

impl Entitlement {
    pub fn new(app_id: impl Into<String>, state: EntitlementState) -> Self {
        Self {
            app_id: app_id.into(),
            state,
            entitled_max_version: None,
            ends_unix: None,
            last_validated_unix: None,
        }
    }
}

/// Entitlement/rollout policy knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntitlementPolicy {
    /// Days of offline grace after a time-boxed entitlement
    /// ends without revalidation. 0 disables grace.
    pub offline_grace_days: u32,
    /// Whether a trial may take nightly-channel updates.
    pub trial_includes_nightly: bool,
    /// Warn (in the plan reasons) when a trial/owned entitlement
    /// ends within this many days.
    pub expiry_warning_days: u32,
}

impl Default for EntitlementPolicy {
    fn default() -> Self {
        Self {
            offline_grace_days: 14,
            trial_includes_nightly: false,
            expiry_warning_days: 7,
        }
    }
}

impl EntitlementPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.offline_grace_days > 365 {
            return Err(format!(
                "offline_grace_days {} over the 365 limit",
                self.offline_grace_days
            ));
        }
        if self.expiry_warning_days > 365 {
            return Err(format!(
                "expiry_warning_days {} over the 365 limit",
                self.expiry_warning_days
            ));
        }
        Ok(())
    }
}

/// What the entitlement alone says about taking `candidate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessDecision {
    /// Owned (perpetual or in-term subscription).
    Full,
    /// In trial, with whole days left (rounded up).
    Trial {
        days_left: i64,
    },
    /// Past the end but inside bounded offline grace.
    OfflineGrace {
        until_unix: i64,
    },
    /// Candidate is past the entitled version ceiling.
    PaidUpgradeRequired {
        entitled_max: Version,
    },
    /// Trial does not cover this channel.
    ChannelNotInTrial {
        channel: String,
    },
    DeniedExpired,
    DeniedRefunded,
    DeniedNone,
}

impl AccessDecision {
    pub fn allows_update(&self) -> bool {
        matches!(
            self,
            AccessDecision::Full
                | AccessDecision::Trial { .. }
                | AccessDecision::OfflineGrace { .. }
        )
    }
    pub fn label(&self) -> String {
        match self {
            AccessDecision::Full => "owned".into(),
            AccessDecision::Trial { days_left } => format!("trial ({days_left} day(s) left)"),
            AccessDecision::OfflineGrace { until_unix } => {
                format!("offline grace until {until_unix}")
            }
            AccessDecision::PaidUpgradeRequired { entitled_max } => {
                format!("paid upgrade required (entitled up to v{entitled_max})")
            }
            AccessDecision::ChannelNotInTrial { channel } => {
                format!("trial does not include the {channel} channel")
            }
            AccessDecision::DeniedExpired => "entitlement expired".into(),
            AccessDecision::DeniedRefunded => "entitlement refunded/revoked".into(),
            AccessDecision::DeniedNone => "no entitlement".into(),
        }
    }
}

/// Evaluate entitlement access for one candidate version/channel
/// at `now_unix`. Clock rollback cannot help: the effective
/// time is `max(now, last_validated)`.
pub fn evaluate_entitlement(
    entitlement: &Entitlement,
    candidate: &Version,
    candidate_channel: &Channel,
    policy: &EntitlementPolicy,
    now_unix: i64,
) -> AccessDecision {
    let now = match entitlement.last_validated_unix {
        Some(validated) => now_unix.max(validated),
        None => now_unix,
    };
    match entitlement.state {
        EntitlementState::Refunded => return AccessDecision::DeniedRefunded,
        EntitlementState::None => return AccessDecision::DeniedNone,
        EntitlementState::Expired => return AccessDecision::DeniedExpired,
        // A trial is time-boxed by definition: no end recorded
        // is incoherent, never unbounded access.
        EntitlementState::Trial if entitlement.ends_unix.is_none() => {
            return AccessDecision::DeniedExpired;
        }
        EntitlementState::Trial | EntitlementState::Owned => {}
    }
    // Time-boxed end: grace only when the end passed without a
    // later successful validation (i.e. the device plausibly
    // could not revalidate). A validation after the end means
    // the source confirmed the state; no grace is invented.
    // Grace extends time only: it must not bypass the trial
    // channel rule or the version ceiling below, so record
    // eligibility here and decide after those checks.
    let mut grace_until = None;
    if let Some(ends) = entitlement.ends_unix {
        if now > ends {
            let validated_after_end = entitlement
                .last_validated_unix
                .map(|v| v > ends)
                .unwrap_or(false);
            let until = ends.saturating_add(i64::from(policy.offline_grace_days) * DAY);
            if !validated_after_end && policy.offline_grace_days > 0 && now <= until {
                grace_until = Some(until);
            } else {
                return AccessDecision::DeniedExpired;
            }
        }
    }
    if entitlement.state == EntitlementState::Trial
        && *candidate_channel == Channel::Nightly
        && !policy.trial_includes_nightly
    {
        return AccessDecision::ChannelNotInTrial {
            channel: candidate_channel.name().to_string(),
        };
    }
    if let Some(max) = &entitlement.entitled_max_version {
        if candidate > max {
            return AccessDecision::PaidUpgradeRequired {
                entitled_max: max.clone(),
            };
        }
    }
    if let Some(until_unix) = grace_until {
        return AccessDecision::OfflineGrace { until_unix };
    }
    match entitlement.state {
        EntitlementState::Trial => {
            let days_left = entitlement
                .ends_unix
                .map(|ends| (ends - now).div_euclid(DAY) + 1)
                .unwrap_or(0)
                .max(0);
            AccessDecision::Trial { days_left }
        }
        _ => AccessDecision::Full,
    }
}

/// One update a verified manifest offers, on one channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelOffer {
    pub channel: Channel,
    pub version: Version,
    /// Staged-rollout wave for this offer, 0..=100.
    pub rollout_percent: u8,
    /// Security-critical: bypasses the rollout wave only.
    pub security_critical: bool,
}

impl ChannelOffer {
    pub fn new(channel: Channel, version: Version) -> Self {
        Self {
            channel,
            version,
            rollout_percent: 100,
            security_critical: false,
        }
    }
}

/// Outcome of resolving which offer (if any) a device may take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelResolution {
    /// Best acceptable strictly-newer offer.
    Resolved(ChannelOffer),
    /// Offers exist but none is strictly newer than installed
    /// (same-version reinstalls and downgrades are named, never
    /// offered as updates).
    NoNewerOffer {
        newest_seen: Option<Version>,
    },
    /// Newer offers exist only on channels this device does not
    /// accept (e.g. beta while on stable).
    ChannelMismatch {
        offered_channels: Vec<String>,
    },
    NoOffers,
}

/// Resolve the best offer for a device on `device_channel` with
/// `installed` (None = fresh install, any acceptable offer is
/// newer). Ties on version prefer the more stable channel;
/// duplicate offers collapse. Bounded input.
pub fn resolve_channel(
    device_channel: &Channel,
    installed: Option<&Version>,
    offers: &[ChannelOffer],
) -> Result<ChannelResolution, String> {
    if offers.len() > MAX_CHANNEL_OFFERS {
        return Err(format!(
            "{} channel offers over the {MAX_CHANNEL_OFFERS} limit",
            offers.len()
        ));
    }
    if offers.is_empty() {
        return Ok(ChannelResolution::NoOffers);
    }
    // Acceptable = channel accepted AND prerelease admitted
    // by the device channel (stable never takes a prerelease
    // candidate, whatever channel the offer claims; a lower
    // stable release still resolves over a higher prerelease).
    let acceptable_offer = |offer: &ChannelOffer| {
        device_channel.accepts(&offer.channel)
            && (device_channel.accepts_prerelease() || offer.version.prerelease.is_empty())
    };
    let mut acceptable: Vec<&ChannelOffer> = Vec::new();
    let mut mismatch_channels: BTreeSet<String> = BTreeSet::new();
    let mut newest_seen: Option<&Version> = None;
    for offer in offers {
        if newest_seen.map(|v| &offer.version > v).unwrap_or(true) {
            newest_seen = Some(&offer.version);
        }
        if acceptable_offer(offer) {
            acceptable.push(offer);
        } else if device_channel.accepts(&offer.channel) {
            mismatch_channels.insert(format!("{} (prerelease)", offer.channel.name()));
        } else {
            mismatch_channels.insert(offer.channel.name().to_string());
        }
    }
    // Strictly newer only: downgrade protection and
    // same-version-is-not-an-update, whatever the channel.
    let newer: Vec<&&ChannelOffer> = acceptable
        .iter()
        .filter(|o| match installed {
            None => true,
            Some(installed) => {
                matches!(
                    compare_versions(installed, &o.version),
                    VersionRelation::Upgrade { .. }
                )
            }
        })
        .collect();
    if newer.is_empty() {
        // Distinguish "newer exists but on a channel we refuse"
        // from "nothing newer anywhere".
        let newer_elsewhere = offers
            .iter()
            .any(|o| !acceptable_offer(o) && installed.map(|i| &o.version > i).unwrap_or(true));
        if newer_elsewhere {
            return Ok(ChannelResolution::ChannelMismatch {
                offered_channels: mismatch_channels.into_iter().collect(),
            });
        }
        return Ok(ChannelResolution::NoNewerOffer {
            newest_seen: newest_seen.cloned(),
        });
    }
    let stability = |c: &Channel| match c {
        Channel::Stable => 3u8,
        Channel::Beta => 2,
        Channel::Nightly => 1,
        Channel::Custom(_) => 0,
    };
    let best = newer
        .into_iter()
        .max_by(|a, b| {
            a.version
                .cmp(&b.version)
                .then_with(|| stability(&a.channel).cmp(&stability(&b.channel)))
                // Security-critical wins an exact tie: it is the
                // same build with the wave bypassed.
                .then_with(|| a.security_critical.cmp(&b.security_critical))
        })
        .expect("newer is non-empty");
    Ok(ChannelResolution::Resolved((*best).clone()))
}

/// Deterministic staged-rollout bucket for (app, install):
/// local hash only, never transmitted. Reuses the channel
/// planner's bucket so every surface buckets identically.
pub fn install_rollout_bucket(app_id: &str, install_id: &str) -> u8 {
    rollout_bucket(app_id, install_id)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ENTITLEMENT_ID_LEN
        && id.trim() == id
        && !id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_format_char(c))
}

/// Inputs for one combined channel + entitlement + rollout plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAccessInput {
    pub app_id: String,
    /// Local install/device id for rollout bucketing. Empty =
    /// not configured; partial waves then fail closed.
    pub install_id: String,
    pub installed: Option<Version>,
    pub device_channel: Channel,
    pub offers: Vec<ChannelOffer>,
    pub entitlement: Entitlement,
    pub policy: EntitlementPolicy,
    pub now_unix: i64,
}

/// The combined decision. Exactly one reason wins, in safety
/// order: entitlement denial and downgrade protection are never
/// overridden by channel or rollout enthusiasm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateAccessDecision {
    Offer {
        version: Version,
        channel: String,
        access: AccessDecision,
    },
    /// Entitled and resolved, but this install is outside the
    /// staged-rollout wave.
    DeferRollout {
        version: Version,
        bucket: u8,
        wave_percent: u8,
    },
    /// Partial wave and no install id to bucket with: fail
    /// closed rather than bypass the publisher's staging.
    DeferRolloutUnknownInstall {
        version: Version,
        wave_percent: u8,
    },
    /// Wave percent over 100 is not a wave: defer fail-closed
    /// instead of clamping to everyone.
    DeferInvalidRollout {
        version: Version,
        wave_percent: u8,
    },
    BlockedEntitlement {
        version: Version,
        access: AccessDecision,
    },
    NoNewerOffer {
        newest_seen: Option<Version>,
    },
    ChannelMismatch {
        offered_channels: Vec<String>,
    },
    NoOffers,
}

impl UpdateAccessDecision {
    pub fn label(&self) -> String {
        match self {
            UpdateAccessDecision::Offer {
                version,
                channel,
                access,
            } => {
                format!("offer v{version} ({channel}, {})", access.label())
            }
            UpdateAccessDecision::DeferRollout {
                version,
                bucket,
                wave_percent,
            } => format!(
                "defer v{version}: install bucket {bucket} outside the {wave_percent}% wave"
            ),
            UpdateAccessDecision::DeferRolloutUnknownInstall {
                version,
                wave_percent,
            } => format!("defer v{version}: {wave_percent}% wave and no install id configured"),
            UpdateAccessDecision::DeferInvalidRollout {
                version,
                wave_percent,
            } => format!(
                "defer v{version}: invalid rollout percent {wave_percent}; refusing to bypass staging"
            ),
            UpdateAccessDecision::BlockedEntitlement { version, access } => {
                format!("blocked v{version}: {}", access.label())
            }
            UpdateAccessDecision::NoNewerOffer { newest_seen } => match newest_seen {
                Some(v) => format!("no newer offer (newest seen v{v}; downgrades refused)"),
                None => "no newer offer".into(),
            },
            UpdateAccessDecision::ChannelMismatch { offered_channels } => {
                format!(
                    "newer offers only on unaccepted channel(s): {}",
                    offered_channels.join(", ")
                )
            }
            UpdateAccessDecision::NoOffers => "no offers".into(),
        }
    }
    pub fn is_offer(&self) -> bool {
        matches!(self, UpdateAccessDecision::Offer { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAccessPlan {
    pub app_id: String,
    pub decision: UpdateAccessDecision,
    /// Human reasons/warnings (expiry soon, grace, security
    /// bypass), bounded by construction.
    pub reasons: Vec<String>,
    /// One bounded audit line for the host log.
    pub audit_line: String,
}

impl UpdateAccessPlan {
    pub fn summary(&self) -> String {
        format!("{}: {}", self.app_id, self.decision.label())
    }
}

/// Plan one app's update access: channel resolution (with
/// downgrade protection), then entitlement, then rollout wave.
pub fn plan_update_access(input: &UpdateAccessInput) -> Result<UpdateAccessPlan, String> {
    input.policy.validate()?;
    if !valid_id(&input.app_id) {
        return Err(format!("malformed app id {:?}", input.app_id));
    }
    if !input.install_id.is_empty() && !valid_id(&input.install_id) {
        return Err("malformed install id".into());
    }
    if input.entitlement.app_id != input.app_id {
        return Err(format!(
            "entitlement is for {:?}, not {:?}",
            input.entitlement.app_id, input.app_id
        ));
    }
    let mut reasons: Vec<String> = Vec::new();
    let decision = match resolve_channel(
        &input.device_channel,
        input.installed.as_ref(),
        &input.offers,
    )? {
        ChannelResolution::NoOffers => UpdateAccessDecision::NoOffers,
        ChannelResolution::NoNewerOffer { newest_seen } => {
            UpdateAccessDecision::NoNewerOffer { newest_seen }
        }
        ChannelResolution::ChannelMismatch { offered_channels } => {
            UpdateAccessDecision::ChannelMismatch { offered_channels }
        }
        ChannelResolution::Resolved(offer) => {
            let access = evaluate_entitlement(
                &input.entitlement,
                &offer.version,
                &offer.channel,
                &input.policy,
                input.now_unix,
            );
            if !access.allows_update() {
                UpdateAccessDecision::BlockedEntitlement {
                    version: offer.version.clone(),
                    access,
                }
            } else {
                if let AccessDecision::OfflineGrace { until_unix } = access {
                    reasons.push(format!(
                        "entitlement past its end; offline grace until {until_unix}"
                    ));
                }
                if let Some(ends) = input.entitlement.ends_unix {
                    let warn_from =
                        ends.saturating_sub(i64::from(input.policy.expiry_warning_days) * DAY);
                    if input.now_unix >= warn_from && input.now_unix <= ends {
                        reasons.push(format!("entitlement ends at {ends}"));
                    }
                }
                let wave = offer.rollout_percent;
                if offer.security_critical && wave != 100 {
                    reasons.push("security-critical update bypasses the rollout wave".into());
                }
                if wave > 100 && !offer.security_critical {
                    UpdateAccessDecision::DeferInvalidRollout {
                        version: offer.version.clone(),
                        wave_percent: wave,
                    }
                } else if wave == 100 || offer.security_critical {
                    UpdateAccessDecision::Offer {
                        version: offer.version.clone(),
                        channel: offer.channel.name().to_string(),
                        access,
                    }
                } else if input.install_id.is_empty() {
                    UpdateAccessDecision::DeferRolloutUnknownInstall {
                        version: offer.version.clone(),
                        wave_percent: wave,
                    }
                } else {
                    let bucket = install_rollout_bucket(&input.app_id, &input.install_id);
                    if bucket < wave {
                        UpdateAccessDecision::Offer {
                            version: offer.version.clone(),
                            channel: offer.channel.name().to_string(),
                            access,
                        }
                    } else {
                        UpdateAccessDecision::DeferRollout {
                            version: offer.version.clone(),
                            bucket,
                            wave_percent: wave,
                        }
                    }
                }
            }
        }
    };
    let audit_line = bounded_detail(&format!(
        "entitlement plan {} channel={} installed={} state={} -> {}",
        input.app_id,
        input.device_channel.name(),
        input
            .installed
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".into()),
        input.entitlement.state.label(),
        decision.label(),
    ));
    Ok(UpdateAccessPlan {
        app_id: input.app_id.clone(),
        decision,
        reasons,
        audit_line,
    })
}

/// Batch plan with exact summary counts. Duplicate app ids are
/// refused (two entitlements for one app is a host bug, not a
/// plan), and the batch is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAccessBatch {
    pub plans: Vec<UpdateAccessPlan>,
    pub offers: usize,
    pub deferred: usize,
    pub blocked: usize,
    pub no_offer: usize,
}

impl UpdateAccessBatch {
    pub fn summary(&self) -> String {
        format!(
            "{} app(s): {} offer(s), {} deferred, {} entitlement-blocked, {} no offer",
            self.plans.len(),
            self.offers,
            self.deferred,
            self.blocked,
            self.no_offer
        )
    }
}

pub fn plan_update_access_batch(inputs: &[UpdateAccessInput]) -> Result<UpdateAccessBatch, String> {
    if inputs.len() > MAX_ENTITLEMENT_BATCH {
        return Err(format!(
            "{} apps over the {MAX_ENTITLEMENT_BATCH} batch limit",
            inputs.len()
        ));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for input in inputs {
        if !seen.insert(input.app_id.as_str()) {
            return Err(format!("duplicate app id {:?} in batch", input.app_id));
        }
    }
    let mut batch = UpdateAccessBatch {
        plans: Vec::with_capacity(inputs.len()),
        offers: 0,
        deferred: 0,
        blocked: 0,
        no_offer: 0,
    };
    for input in inputs {
        let plan = plan_update_access(input)?;
        match &plan.decision {
            UpdateAccessDecision::Offer { .. } => batch.offers += 1,
            UpdateAccessDecision::DeferRollout { .. }
            | UpdateAccessDecision::DeferRolloutUnknownInstall { .. }
            | UpdateAccessDecision::DeferInvalidRollout { .. } => batch.deferred += 1,
            UpdateAccessDecision::BlockedEntitlement { .. } => batch.blocked += 1,
            _ => batch.no_offer += 1,
        }
        batch.plans.push(plan);
    }
    Ok(batch)
}

fn bounded_detail(detail: &str) -> String {
    if detail.chars().count() > MAX_AUDIT_DETAIL_CHARS {
        let kept: String = detail.chars().take(MAX_AUDIT_DETAIL_CHARS).collect();
        format!("{kept}... [truncated]")
    } else {
        detail.to_string()
    }
}

/// Bounded local audit log for entitlement decisions, same
/// shape as the agent facades (newest 512, marked truncation).
/// Local only; nothing is transmitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntitlementAudit {
    entries: Vec<(i64, String)>,
}

impl EntitlementAudit {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(&mut self, at_unix: i64, plan: &UpdateAccessPlan) {
        if self.entries.len() >= MAX_AUDIT_ENTRIES {
            self.entries
                .drain(..self.entries.len() - (MAX_AUDIT_ENTRIES - 1));
        }
        self.entries
            .push((at_unix, bounded_detail(&plan.audit_line)));
    }
    pub fn entries(&self) -> &[(i64, String)] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }
    fn input(state: EntitlementState) -> UpdateAccessInput {
        UpdateAccessInput {
            app_id: "crabby-notes".into(),
            install_id: "install-1".into(),
            installed: Some(v("1.0.0")),
            device_channel: Channel::Stable,
            offers: vec![ChannelOffer::new(Channel::Stable, v("1.1.0"))],
            entitlement: Entitlement::new("crabby-notes", state),
            policy: EntitlementPolicy::default(),
            now_unix: 1_800_000_000,
        }
    }
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn state_machine_legal_and_illegal_transitions() {
        use EntitlementEvent::*;
        use EntitlementState::*;
        assert_eq!(transition(None, StartTrial).unwrap(), Trial);
        assert_eq!(transition(Trial, Purchase).unwrap(), Owned);
        assert_eq!(transition(Trial, Expire).unwrap(), Expired);
        assert_eq!(transition(Owned, Refund).unwrap(), Refunded);
        assert_eq!(transition(Owned, Revoke).unwrap(), Refunded);
        assert_eq!(transition(Expired, Renew).unwrap(), Owned);
        assert_eq!(transition(Refunded, Purchase).unwrap(), Owned);
        for (state, event) in [
            (Refunded, Renew),
            (Refunded, StartTrial),
            (Expired, StartTrial),
            (None, Expire),
            (None, Refund),
            (Owned, StartTrial),
            (Trial, Renew),
        ] {
            assert!(transition(state, event).is_err(), "{state:?}+{event:?}");
        }
    }

    #[test]
    fn owned_offers_refunded_and_none_block() {
        assert!(plan_update_access(&input(EntitlementState::Owned))
            .unwrap()
            .decision
            .is_offer());
        for state in [
            EntitlementState::Refunded,
            EntitlementState::None,
            EntitlementState::Expired,
        ] {
            let plan = plan_update_access(&input(state)).unwrap();
            assert!(
                matches!(
                    plan.decision,
                    UpdateAccessDecision::BlockedEntitlement { .. }
                ),
                "{state:?}"
            );
        }
    }

    #[test]
    fn downgrade_and_same_version_never_offered() {
        let mut i = input(EntitlementState::Owned);
        i.offers = vec![
            ChannelOffer::new(Channel::Stable, v("0.9.0")),
            ChannelOffer::new(Channel::Beta, v("1.0.0")),
        ];
        i.device_channel = Channel::Beta;
        let plan = plan_update_access(&i).unwrap();
        assert!(matches!(
            plan.decision,
            UpdateAccessDecision::NoNewerOffer { .. }
        ));
    }

    #[test]
    fn channel_resolution_prefers_newer_stable_for_beta_and_refuses_beta_for_stable() {
        let offers = vec![
            ChannelOffer::new(Channel::Beta, v("2.0.0-beta1")),
            ChannelOffer::new(Channel::Stable, v("2.0.0")),
        ];
        match resolve_channel(&Channel::Beta, Some(&v("1.0.0")), &offers).unwrap() {
            ChannelResolution::Resolved(o) => {
                assert_eq!(o.channel, Channel::Stable);
                assert_eq!(o.version, v("2.0.0"));
            }
            other => panic!("{other:?}"),
        }
        // Stable device, only beta newer: mismatch, not an offer.
        let offers = vec![ChannelOffer::new(Channel::Beta, v("2.0.0"))];
        assert!(matches!(
            resolve_channel(&Channel::Stable, Some(&v("1.0.0")), &offers).unwrap(),
            ChannelResolution::ChannelMismatch { .. }
        ));
        // Nightly device accepts stable; custom accepts only itself.
        let offers = vec![ChannelOffer::new(Channel::Stable, v("2.0.0"))];
        assert!(matches!(
            resolve_channel(&Channel::Nightly, Some(&v("1.0.0")), &offers).unwrap(),
            ChannelResolution::Resolved(_)
        ));
        assert!(matches!(
            resolve_channel(
                &Channel::Custom("insider".into()),
                Some(&v("1.0.0")),
                &offers
            )
            .unwrap(),
            ChannelResolution::ChannelMismatch { .. }
        ));
    }

    #[test]
    fn trial_days_nightly_exclusion_and_expiry() {
        let mut i = input(EntitlementState::Trial);
        i.entitlement.ends_unix = Some(NOW + 3 * DAY);
        let plan = plan_update_access(&i).unwrap();
        assert!(matches!(
            plan.decision,
            UpdateAccessDecision::Offer {
                access: AccessDecision::Trial { .. },
                ..
            }
        ));
        // Nightly candidate under trial: blocked by default.
        i.device_channel = Channel::Nightly;
        i.offers = vec![ChannelOffer::new(Channel::Nightly, v("1.2.0"))];
        let plan = plan_update_access(&i).unwrap();
        assert!(matches!(
            plan.decision,
            UpdateAccessDecision::BlockedEntitlement {
                access: AccessDecision::ChannelNotInTrial { .. },
                ..
            }
        ));
        i.policy.trial_includes_nightly = true;
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn proof51_offline_grace_does_not_bypass_version_ceiling() {
        // Grace extends time only: a candidate past the paid
        // ceiling stays a paid upgrade inside the grace window.
        let mut i = input(EntitlementState::Owned);
        i.entitlement.ends_unix = Some(NOW - DAY);
        i.entitlement.last_validated_unix = Some(NOW - 10 * DAY);
        i.entitlement.entitled_max_version = Some(v("1.0.0"));
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("2.0.0"))];
        let plan = plan_update_access(&i).unwrap();
        assert!(
            matches!(
                plan.decision,
                UpdateAccessDecision::BlockedEntitlement {
                    access: AccessDecision::PaidUpgradeRequired { .. },
                    ..
                }
            ),
            "{:?}",
            plan.decision
        );
        // Inside the ceiling, grace still applies.
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("1.0.0"))];
        i.installed = Some(v("0.9.0"));
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn proof51_offline_grace_does_not_bypass_trial_channel() {
        let mut i = input(EntitlementState::Trial);
        i.entitlement.ends_unix = Some(NOW - DAY);
        i.entitlement.last_validated_unix = Some(NOW - 10 * DAY);
        i.device_channel = Channel::Nightly;
        i.offers = vec![ChannelOffer::new(Channel::Nightly, v("1.2.0"))];
        let plan = plan_update_access(&i).unwrap();
        assert!(
            matches!(
                plan.decision,
                UpdateAccessDecision::BlockedEntitlement {
                    access: AccessDecision::ChannelNotInTrial { .. },
                    ..
                }
            ),
            "{:?}",
            plan.decision
        );
    }

    #[test]
    fn offline_grace_only_without_post_end_validation_and_clock_rollback_fails() {
        let mut i = input(EntitlementState::Owned);
        i.entitlement.ends_unix = Some(NOW - 2 * DAY);
        i.entitlement.last_validated_unix = Some(NOW - 10 * DAY);
        let plan = plan_update_access(&i).unwrap();
        assert!(matches!(
            plan.decision,
            UpdateAccessDecision::Offer {
                access: AccessDecision::OfflineGrace { .. },
                ..
            }
        ));
        // Validated after the end: source confirmed expiry.
        i.entitlement.last_validated_unix = Some(NOW - DAY);
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::BlockedEntitlement {
                access: AccessDecision::DeniedExpired,
                ..
            }
        ));
        // Past grace entirely.
        i.entitlement.ends_unix = Some(NOW - 60 * DAY);
        i.entitlement.last_validated_unix = Some(NOW - 70 * DAY);
        assert!(!plan_update_access(&i).unwrap().decision.is_offer());
        // Clock rolled back before the end: effective time uses
        // last validation, so no resurrection.
        i.entitlement.state = EntitlementState::Owned;
        i.entitlement.ends_unix = Some(NOW - DAY);
        i.entitlement.last_validated_unix = Some(NOW);
        i.now_unix = NOW - 30 * DAY;
        assert!(!plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn refund_ends_access_even_inside_grace() {
        let mut i = input(EntitlementState::Refunded);
        i.entitlement.ends_unix = Some(NOW + 30 * DAY);
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::BlockedEntitlement {
                access: AccessDecision::DeniedRefunded,
                ..
            }
        ));
    }

    #[test]
    fn paid_upgrade_ceiling_named_not_hidden() {
        let mut i = input(EntitlementState::Owned);
        i.entitlement.entitled_max_version = Some(v("1.9.9"));
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("2.0.0"))];
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::BlockedEntitlement {
                access: AccessDecision::PaidUpgradeRequired { .. },
                ..
            }
        ));
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("1.9.0"))];
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn rollout_bucket_deterministic_wave_and_fail_closed() {
        assert_eq!(
            install_rollout_bucket("app", "install-1"),
            install_rollout_bucket("app", "install-1")
        );
        assert!(install_rollout_bucket("app", "install-1") < 100);
        let mut i = input(EntitlementState::Owned);
        i.offers[0].rollout_percent = 0; // nobody in wave
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::DeferRollout { .. }
        ));
        // No install id + partial wave: fail closed.
        i.install_id = String::new();
        i.offers[0].rollout_percent = 50;
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::DeferRolloutUnknownInstall { .. }
        ));
        // Security-critical bypasses wave, not entitlement.
        i.offers[0].security_critical = true;
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
        i.entitlement.state = EntitlementState::Refunded;
        assert!(!plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn hostile_and_bounded_inputs_refused() {
        let mut i = input(EntitlementState::Owned);
        i.app_id = "bad\u{202e}app".into();
        i.entitlement.app_id = i.app_id.clone();
        assert!(plan_update_access(&i).is_err());
        let mut i = input(EntitlementState::Owned);
        i.entitlement.app_id = "other-app".into();
        assert!(plan_update_access(&i).is_err());
        let mut i = input(EntitlementState::Owned);
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("2.0.0")); MAX_CHANNEL_OFFERS + 1];
        assert!(plan_update_access(&i).is_err());
        let batch = vec![input(EntitlementState::Owned); MAX_ENTITLEMENT_BATCH + 1];
        assert!(plan_update_access_batch(&batch).is_err());
        let dup = vec![
            input(EntitlementState::Owned),
            input(EntitlementState::Owned),
        ];
        assert!(plan_update_access_batch(&dup).is_err());
        let bad_policy = EntitlementPolicy {
            offline_grace_days: 999,
            ..EntitlementPolicy::default()
        };
        assert!(bad_policy.validate().is_err());
    }

    #[test]
    fn batch_counts_and_bounded_audit() {
        let mut a = input(EntitlementState::Owned);
        let mut b = input(EntitlementState::Refunded);
        b.app_id = "crabby-paint".into();
        b.entitlement.app_id = "crabby-paint".into();
        a.offers[0].rollout_percent = 100;
        let batch = plan_update_access_batch(&[a, b]).unwrap();
        assert_eq!((batch.offers, batch.blocked), (1, 1));
        let mut audit = EntitlementAudit::new();
        for n in 0..(MAX_AUDIT_ENTRIES + 50) {
            audit.record(NOW + n as i64, &batch.plans[0]);
        }
        assert_eq!(audit.entries().len(), MAX_AUDIT_ENTRIES);
        assert!(audit.entries()[0].1.contains("crabby-notes"));
    }

    #[test]
    fn chief2141_stable_prerelease_and_invalid_wave_fail_closed() {
        // Stable device: a prerelease offer never resolves,
        // and a lower stable release still wins over a higher
        // prerelease. Beta device opted into prereleases.
        let mut i = input(EntitlementState::Owned);
        i.offers = vec![
            ChannelOffer::new(Channel::Stable, v("2.0.0-rc1")),
            ChannelOffer::new(Channel::Stable, v("1.5.0")),
        ];
        let plan = plan_update_access(&i).unwrap();
        assert!(plan.decision.is_offer(), "{plan:?}");
        assert!(plan.decision.label().contains("1.5.0"), "{plan:?}");
        i.offers = vec![ChannelOffer::new(Channel::Stable, v("2.0.0-rc1"))];
        let plan = plan_update_access(&i).unwrap();
        assert!(!plan.decision.is_offer(), "{plan:?}");
        assert!(plan.decision.label().contains("prerelease"), "{plan:?}");
        i.device_channel = Channel::Beta;
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
        // Invalid wave percent defers fail-closed instead of
        // clamping to everyone; security-critical still
        // bypasses the wave (never entitlement).
        let mut i = input(EntitlementState::Owned);
        i.offers[0].rollout_percent = 200;
        let plan = plan_update_access(&i).unwrap();
        assert!(!plan.decision.is_offer(), "{plan:?}");
        assert!(plan.decision.label().contains("200"), "{plan:?}");
        i.offers[0].security_critical = true;
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
    }

    #[test]
    fn fresh_install_and_no_offers() {
        let mut i = input(EntitlementState::Owned);
        i.installed = None;
        assert!(plan_update_access(&i).unwrap().decision.is_offer());
        i.offers.clear();
        assert!(matches!(
            plan_update_access(&i).unwrap().decision,
            UpdateAccessDecision::NoOffers
        ));
    }
}
