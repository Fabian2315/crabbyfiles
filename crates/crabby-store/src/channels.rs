//! Update channels, per-app update policy (pin / skip / hold /
//! staged rollout), and rollback planning.
//!
//! The signed manifest already carries a `channel:` field and
//! [`crate::check_updates`] already refuses downgrades; what was
//! missing is the policy layer between "a verified manifest offers
//! vX" and "show/install it on this device":
//!
//! - **Channels**: stable / beta / nightly (plus custom names). A
//!   device on a less-stable channel also accepts more-stable
//!   manifests (a beta user still gets the stable release); the
//!   reverse never happens silently. Moving to a *more* stable
//!   channel never downgrades an installed app — it waits until
//!   that channel catches up, or the user reinstalls explicitly.
//! - **Pin / skip / hold**: pin an app at a version, skip one
//!   specific offered version, or hold all updates until a time.
//! - **Staged rollout**: a deterministic per-device bucket
//!   (FNV-1a of app id + device id) against a rollout percentage,
//!   so a release can reach 10% of devices first and the same
//!   device consistently lands in the same bucket for an app.
//!   A partial wave with no device id, or a percent over 100,
//!   fails closed here (never bucket-the-empty-id, never clamp
//!   an invalid wave to everyone). A stable-channel device is
//!   likewise never offered a prerelease candidate, whatever
//!   channel the manifest claims: prereleases belong to the
//!   beta/nightly/custom channels that opted into them.
//! - **Revocation**: an installed build yanked by a signed
//!   `revoked:` line is offered its replacement despite
//!   pin/skip/hold/rollout (like the security floor, but for an
//!   exact version), and a rollback *to* a yanked version is
//!   refused outright.
//! - **Rollback**: plan a return to an older version *only* when a
//!   signature-verified manifest itself lists that exact version
//!   (publisher-issued), the user explicitly confirmed, and the
//!   data-compatibility risk was acknowledged. This planner never
//!   weakens signature or anti-rollback checks: an older manifest
//!   still has to pass the freshness gate in [`crate::remote`], or
//!   the publisher re-issues it with a newer `generated-at`.
//!
//! Everything here is pure policy over already-verified data; it
//! fetches nothing and installs nothing.

use std::collections::BTreeMap;

use crate::{Manifest, UpdateOffer, Version};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Beta,
    Nightly,
    Custom(String),
}

impl Channel {
    pub fn parse(name: &str) -> Channel {
        // Exact spellings only: a folded/padded/spoofed name
        // (`STABLE`, ` stable`, `beta\u{200b}`) is a custom
        // channel with its spelling preserved, never the
        // built-in a device on that channel would accept.
        // Distinct custom spellings stay distinct.
        match name {
            "stable" => Channel::Stable,
            "beta" => Channel::Beta,
            "nightly" => Channel::Nightly,
            other => Channel::Custom(other.to_string()),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Channel::Stable => "stable",
            Channel::Beta => "beta",
            Channel::Nightly => "nightly",
            Channel::Custom(n) => n,
        }
    }

    /// Higher = more stable. Custom channels rank below nightly:
    /// they accept only their own manifests.
    fn stability(&self) -> u8 {
        match self {
            Channel::Stable => 3,
            Channel::Beta => 2,
            Channel::Nightly => 1,
            Channel::Custom(_) => 0,
        }
    }

    /// May a device on `self` accept a manifest published to
    /// `manifest_channel`? Same channel always; a more-stable
    /// manifest is also fine (beta/nightly users get stable
    /// releases); a less-stable or different custom channel is not.
    pub fn accepts(&self, manifest_channel: &Channel) -> bool {
        if self == manifest_channel {
            return true;
        }
        !matches!(self, Channel::Custom(_))
            && !matches!(manifest_channel, Channel::Custom(_))
            && manifest_channel.stability() > self.stability()
    }

    /// May a device on `self` be offered a prerelease version
    /// (e.g. `2.0.0-rc1`)? Stable never; beta/nightly/custom
    /// opted into prerelease trains by choosing the channel.
    pub fn accepts_prerelease(&self) -> bool {
        !matches!(self, Channel::Stable)
    }
}

/// What switching this device from one channel to another means
/// for an app currently at `installed`, given the target channel's
/// latest known version (`target_latest`, if a verified manifest
/// for it was seen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelSwitch {
    /// Same channel; nothing changes.
    NoChange,
    /// Moving to a less-stable channel: offers may appear.
    MoreFrequent,
    /// Moving to a more-stable channel whose latest is already
    /// >= installed: seamless.
    Seamless,
    /// Moving to a more-stable channel that has not caught up:
    /// stay on the installed build (never downgrade) until it does.
    WaitForCatchUp {
        installed: Version,
        target_latest: Version,
    },
    /// Target channel's latest is unknown; cannot promise seamless.
    UnknownTarget,
}

pub fn assess_channel_switch(
    from: &Channel,
    to: &Channel,
    installed: &Version,
    target_latest: Option<&Version>,
) -> ChannelSwitch {
    if from == to {
        return ChannelSwitch::NoChange;
    }
    if to.stability() < from.stability() || matches!(to, Channel::Custom(_)) {
        return ChannelSwitch::MoreFrequent;
    }
    match target_latest {
        None => ChannelSwitch::UnknownTarget,
        Some(latest) if latest >= installed => ChannelSwitch::Seamless,
        Some(latest) => ChannelSwitch::WaitForCatchUp {
            installed: installed.clone(),
            target_latest: latest.clone(),
        },
    }
}

/// Per-device update policy. Defaults: stable channel, no pins,
/// no hold, 100% rollout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePolicy {
    pub channel: Channel,
    /// app_id -> version the app must not move past. An offer
    /// *equal* to the pin is allowed (reaching the pin); beyond
    /// it is held.
    pub pinned: BTreeMap<String, Version>,
    /// app_id -> one specific version the user skipped. A later
    /// version is offered normally.
    pub skipped: BTreeMap<String, Version>,
    /// Hold all updates until this Unix time.
    pub hold_until_unix: Option<i64>,
    /// Staged-rollout percentage, 0..=100.
    pub rollout_percent: u8,
    /// Stable per-device identifier for rollout bucketing. Not a
    /// secret; never sent anywhere by this module.
    pub device_id: String,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            channel: Channel::Stable,
            pinned: BTreeMap::new(),
            skipped: BTreeMap::new(),
            hold_until_unix: None,
            rollout_percent: 100,
            device_id: String::new(),
        }
    }
}

/// Deterministic rollout bucket 0..100 for (app, device).
pub fn rollout_bucket(app_id: &str, device_id: &str) -> u8 {
    // FNV-1a 64: stable across runs/platforms, no dependency.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in app_id.bytes().chain([0]).chain(device_id.bytes()) {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash % 100) as u8
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfferDecision {
    Offer,
    /// Installed build is below the signed security floor.
    /// Offered despite pin/skip/hold/rollout deferral; the
    /// user still chooses to install (no silent updates).
    SecurityUpdate {
        floor: Version,
    },
    /// Installed build is yanked by a signed `revoked:` line.
    /// Offered despite pin/skip/hold/rollout deferral; the
    /// user still chooses to install (no silent updates).
    RevokedInstalled {
        reason: String,
    },
    ChannelMismatch {
        manifest_channel: String,
    },
    /// Prerelease candidate offered to a stable-channel
    /// device. Channel semantics, not a deferral preference:
    /// it outranks the security/revocation overrides, like
    /// `ChannelMismatch`, because the fix belongs in a stable
    /// release (or the user switches channel explicitly).
    PrereleaseOnStable {
        available: Version,
    },
    Pinned {
        pin: Version,
    },
    SkippedVersion,
    Held {
        until_unix: i64,
    },
    /// This device is outside the current rollout wave.
    DeferredRollout {
        bucket: u8,
        percent: u8,
    },
    /// Partial wave but no device id configured: staging
    /// cannot be evaluated, so it is never bypassed by
    /// bucketing the empty id.
    DeferredRolloutNoDevice {
        percent: u8,
    },
    /// Rollout percent over 100 is not a wave; refusing is
    /// fail-closed where clamping would offer everyone.
    InvalidRolloutPercent {
        percent: u8,
    },
}

impl OfferDecision {
    pub fn is_offer(&self) -> bool {
        matches!(
            self,
            OfferDecision::Offer
                | OfferDecision::SecurityUpdate { .. }
                | OfferDecision::RevokedInstalled { .. }
        )
    }
    pub fn label(&self) -> String {
        match self {
            OfferDecision::Offer => "Update available".into(),
            OfferDecision::SecurityUpdate { floor } => {
                format!("Security update required (installed build is below the v{floor} floor)")
            }
            OfferDecision::RevokedInstalled { reason } => {
                format!("Installed build was revoked by the publisher ({reason}); update required")
            }
            OfferDecision::ChannelMismatch { manifest_channel } => {
                format!("Manifest is for the {manifest_channel} channel")
            }
            OfferDecision::PrereleaseOnStable { available } => format!(
                "v{available} is a prerelease; the stable channel only offers stable releases"
            ),
            OfferDecision::Pinned { pin } => format!("Pinned at v{pin}"),
            OfferDecision::SkippedVersion => "This version was skipped".into(),
            OfferDecision::Held { .. } => "Updates held".into(),
            OfferDecision::DeferredRollout { percent, .. } => {
                format!("Staged rollout ({percent}% of devices so far)")
            }
            OfferDecision::DeferredRolloutNoDevice { percent } => format!(
                "Staged rollout ({percent}% of devices so far); no device id configured, refusing to bypass staging"
            ),
            OfferDecision::InvalidRolloutPercent { percent } => {
                format!("Invalid rollout percent {percent}; refusing to bypass staging")
            }
        }
    }
}

/// Decide one offer under policy. Check order is deliberate:
/// channel first (a wrong-channel manifest, or a prerelease
/// candidate on the stable channel, is not ours to act on),
/// then signed revocation / security floor (a yanked or
/// below-floor build is not a deferral preference; both override
/// pin/skip/hold/rollout), then explicit user choices
/// (pin/skip/hold), then rollout (fail-closed on a missing
/// device id or an invalid percent).
pub fn evaluate_offer(
    offer: &UpdateOffer,
    manifest_channel: &Channel,
    policy: &UpdatePolicy,
    now_unix: i64,
) -> OfferDecision {
    if !policy.channel.accepts(manifest_channel) {
        return OfferDecision::ChannelMismatch {
            manifest_channel: manifest_channel.name().to_string(),
        };
    }
    if !policy.channel.accepts_prerelease() && !offer.available.prerelease.is_empty() {
        return OfferDecision::PrereleaseOnStable {
            available: offer.available.clone(),
        };
    }
    if let Some(reason) = &offer.installed_revocation {
        return OfferDecision::RevokedInstalled {
            reason: reason.clone(),
        };
    }
    if offer.below_security_floor() {
        return OfferDecision::SecurityUpdate {
            floor: offer
                .security_floor
                .clone()
                .expect("below floor implies a floor"),
        };
    }
    if let Some(pin) = policy.pinned.get(&offer.app_id) {
        if offer.available > *pin {
            return OfferDecision::Pinned { pin: pin.clone() };
        }
    }
    if policy.skipped.get(&offer.app_id) == Some(&offer.available) {
        return OfferDecision::SkippedVersion;
    }
    if let Some(until) = policy.hold_until_unix {
        if now_unix < until {
            return OfferDecision::Held { until_unix: until };
        }
    }
    let percent = policy.rollout_percent;
    if percent > 100 {
        return OfferDecision::InvalidRolloutPercent { percent };
    }
    if percent < 100 {
        if policy.device_id.is_empty() {
            return OfferDecision::DeferredRolloutNoDevice { percent };
        }
        let bucket = rollout_bucket(&offer.app_id, &policy.device_id);
        if bucket >= percent {
            return OfferDecision::DeferredRollout { bucket, percent };
        }
    }
    OfferDecision::Offer
}

/// Evaluate every offer, keeping the decision beside each one so
/// the UI can explain held/deferred updates instead of hiding them.
pub fn evaluate_offers(
    offers: &[UpdateOffer],
    manifest_channel: &Channel,
    policy: &UpdatePolicy,
    now_unix: i64,
) -> Vec<(UpdateOffer, OfferDecision)> {
    offers
        .iter()
        .map(|o| {
            (
                o.clone(),
                evaluate_offer(o, manifest_channel, policy, now_unix),
            )
        })
        .collect()
}

// ---------------------------------------------------------------- rollback

/// Installed-version history for one app, newest last. This is
/// what makes "roll back to the version that worked" answerable
/// without guessing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionHistory {
    pub entries: Vec<HistoryRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRecord {
    pub version: Version,
    pub installed_at_unix: i64,
    /// Marked known-good (ran fine / user confirmed).
    pub known_good: bool,
}

impl VersionHistory {
    pub fn record(&mut self, version: Version, installed_at_unix: i64, known_good: bool) {
        self.entries.push(HistoryRecord {
            version,
            installed_at_unix,
            known_good,
        });
        // Bounded history: keep the newest 64 records. Rollback
        // targets are recent known-good builds; an unbounded
        // history would grow the state file forever.
        const MAX_HISTORY: usize = 64;
        if self.entries.len() > MAX_HISTORY {
            let excess = self.entries.len() - MAX_HISTORY;
            self.entries.drain(..excess);
        }
    }

    /// Most recent known-good version strictly older than `current`
    /// — the natural rollback target.
    pub fn last_known_good_before(&self, current: &Version) -> Option<&HistoryRecord> {
        self.entries
            .iter()
            .rev()
            .find(|r| r.known_good && r.version < *current)
    }

    /// Line format `version|installed_at_unix|known_good(0/1)`,
    /// one record per line. Strict on parse: a malformed line is
    /// an error, never silently dropped history.
    pub fn encode(&self) -> String {
        self.entries
            .iter()
            .map(|r| {
                format!(
                    "{}|{}|{}\n",
                    r.version.raw, r.installed_at_unix, r.known_good as u8
                )
            })
            .collect()
    }

    pub fn decode(text: &str) -> Result<VersionHistory, String> {
        if text.lines().count() > 256 {
            return Err("history: too many records".into());
        }
        let mut entries = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 3 {
                return Err(format!("history line {}: expected 3 fields", i + 1));
            }
            let version = Version::parse(parts[0])
                .ok_or_else(|| format!("history line {}: bad version", i + 1))?;
            // Canonical spelling only, like every other
            // persisted version field: "v1.2.3" and padded
            // forms are second spellings of one rollback
            // target the writer never emits.
            if version.raw != parts[0] {
                return Err(format!("history line {}: version is not canonical", i + 1));
            }
            let installed_at_unix: i64 = parts[1]
                .parse()
                .map_err(|_| format!("history line {}: bad timestamp", i + 1))?;
            if installed_at_unix < 0
                || installed_at_unix > crate::state::MAX_STATE_EPOCH
                || installed_at_unix.to_string() != parts[1]
            {
                return Err(format!("history line {}: bad timestamp", i + 1));
            }
            let known_good = match parts[2] {
                "0" => false,
                "1" => true,
                _ => return Err(format!("history line {}: bad known-good flag", i + 1)),
            };
            entries.push(HistoryRecord {
                version,
                installed_at_unix,
                known_good,
            });
        }
        Ok(VersionHistory { entries })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackPlan {
    pub app_id: String,
    pub from: Version,
    pub to: Version,
    /// Exact artifact the signed manifest pins for `to`.
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub url: String,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollbackRefusal {
    /// Manifest signature was not verified against a pinned key.
    ManifestNotVerified,
    /// A "verified" manifest no signed manifest could carry
    /// (zero/implausible size, malformed hash, plain-http or
    /// traversing URL, rollout over 100, duplicate app ids):
    /// re-validated here so rollback fails closed before any
    /// download, like the install planner.
    ManifestInvalid(String),
    /// Rollback is destructive-adjacent; it needs explicit consent.
    NotConfirmed,
    /// Older builds may not read newer data; user must acknowledge
    /// (and ideally back up) first.
    DataRiskNotAcknowledged,
    /// The verified manifest does not list the target version.
    /// Rollback artifacts are never fetched from unsigned sources.
    TargetNotInManifest {
        target: Version,
    },
    /// Target is not older than installed (that is an update or a
    /// reinstall, not a rollback).
    TargetNotOlder {
        installed: Version,
        target: Version,
    },
    ChannelMismatch {
        manifest_channel: String,
    },
    /// Target version is yanked by a signed `revoked:` line;
    /// rolling back onto a pulled build is never planned.
    TargetRevoked {
        target: Version,
        reason: String,
    },
}

impl RollbackRefusal {
    pub fn label(&self) -> String {
        match self {
            RollbackRefusal::ManifestNotVerified => {
                "Manifest signature not verified; refusing rollback".into()
            }
            RollbackRefusal::ManifestInvalid(why) => {
                format!("Manifest is invalid ({why}); refusing rollback")
            }
            RollbackRefusal::NotConfirmed => "Rollback needs explicit confirmation".into(),
            RollbackRefusal::DataRiskNotAcknowledged => {
                "Acknowledge that the older build may not read newer data (back up first)".into()
            }
            RollbackRefusal::TargetNotInManifest { target } => format!(
                "v{target} is not listed in the signed manifest; \
                 rollback artifacts are never fetched from unsigned sources"
            ),
            RollbackRefusal::TargetNotOlder { installed, target } => {
                format!("v{target} is not older than installed v{installed}")
            }
            RollbackRefusal::ChannelMismatch { manifest_channel } => {
                format!("Manifest is for the {manifest_channel} channel")
            }
            RollbackRefusal::TargetRevoked { target, reason } => format!(
                "v{target} was revoked by the publisher ({reason}); refusing rollback onto a yanked build"
            ),
        }
    }
}

/// Plan a rollback of `app_id` from `installed` to `target`.
///
/// `manifest` must be the parsed signed manifest and
/// `manifest_verified` true only after Ed25519 verification against
/// the pinned key actually passed (same contract as
/// [`crate::plan::build_install_plan`]). The manifest lists one
/// version per app, so a rollback is plannable exactly when the
/// publisher's signed manifest itself lists the older version —
/// e.g. a re-issued manifest after a bad release. This function
/// grants no freshness exception: the manifest must still pass
/// the anti-rollback gate before anything is downloaded.
#[allow(clippy::too_many_arguments)]
pub fn plan_rollback(
    app_id: &str,
    installed: &Version,
    target: &Version,
    manifest: &Manifest,
    manifest_verified: bool,
    policy_channel: &Channel,
    user_confirmed: bool,
    data_risk_acknowledged: bool,
) -> Result<RollbackPlan, RollbackRefusal> {
    if !manifest_verified {
        return Err(RollbackRefusal::ManifestNotVerified);
    }
    // Re-validate even a verified manifest: a caller-built
    // value must not plan a rollback to a zero-size, bad-hash,
    // or plain-http artifact the download path would refuse.
    manifest
        .validate()
        .map_err(|e| RollbackRefusal::ManifestInvalid(e.to_string()))?;
    let manifest_channel = Channel::parse(&manifest.channel);
    if !policy_channel.accepts(&manifest_channel) {
        return Err(RollbackRefusal::ChannelMismatch {
            manifest_channel: manifest.channel.clone(),
        });
    }
    if target >= installed {
        return Err(RollbackRefusal::TargetNotOlder {
            installed: installed.clone(),
            target: target.clone(),
        });
    }
    let entry = manifest
        .entry(app_id)
        .filter(|e| &e.version == target)
        .ok_or_else(|| RollbackRefusal::TargetNotInManifest {
            target: target.clone(),
        })?;
    if let Some(r) = entry.revocation(target) {
        return Err(RollbackRefusal::TargetRevoked {
            target: target.clone(),
            reason: r.reason.clone(),
        });
    }
    if !user_confirmed {
        return Err(RollbackRefusal::NotConfirmed);
    }
    if !data_risk_acknowledged {
        return Err(RollbackRefusal::DataRiskNotAcknowledged);
    }
    let mut warnings = vec![
        format!("v{target} may not read data written by v{installed}; back up app data first"),
        "Security fixes in the newer build will be lost until you update again".into(),
    ];
    if !target.prerelease.is_empty() {
        warnings.push(format!(
            "v{target} is a prerelease build; rolling back onto it is explicit-consent only"
        ));
    }
    Ok(RollbackPlan {
        app_id: app_id.to_string(),
        from: installed.clone(),
        to: target.clone(),
        size_bytes: entry.size_bytes,
        // Canonical lowercase, as the manifest parser emits:
        // downstream exact comparisons must not see a second
        // spelling of the same pinned hash.
        sha256_hex: entry.sha256_hex.to_ascii_lowercase(),
        url: entry.url.clone(),
        steps: vec![
            format!(
                "Verify the manifest passed signature + freshness/anti-rollback gates \
                 (channel {})",
                manifest.channel
            ),
            format!(
                "Download v{target} ({} bytes) from the signed manifest URL",
                entry.size_bytes
            ),
            "Verify size + SHA-256 against the signed manifest before staging".into(),
            format!("Stage v{target}; keep v{installed} until the staged build verifies"),
            "Swap versions; record the rollback in version history".into(),
        ],
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ManifestEntry;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn offer(app: &str, installed: &str, available: &str) -> UpdateOffer {
        UpdateOffer {
            app_id: app.into(),
            installed: v(installed),
            available: v(available),
            size_bytes: 1000,
            release_notes: String::new(),
            delta_size_bytes: None,
            security_floor: None,
            installed_revocation: None,
        }
    }

    #[test]
    fn chief0025_store_history_decode_canonical_version_and_epoch() {
        // Every other persisted version field requires the
        // canonical spelling the writer emits; history accepted
        // "v1.2.3" and padded forms, a second spelling of one
        // rollback target. Timestamps past the last expressible
        // manifest stamp are likewise not writer output.
        for bad in [
            "v1.2.3|100|1\n",
            " 1.2.3|100|1\n",
            "1.2.3 |100|1\n",
            "1.2.3|253402300800|1\n",
        ] {
            assert!(VersionHistory::decode(bad).is_err(), "{bad:?}");
        }
        assert!(VersionHistory::decode("1.2.3|100|1\n").is_ok());
    }

    #[test]
    fn channel_acceptance_matrix() {
        use Channel::*;
        assert!(Stable.accepts(&Stable));
        assert!(!Stable.accepts(&Beta));
        assert!(!Stable.accepts(&Nightly));
        assert!(Beta.accepts(&Stable) && Beta.accepts(&Beta));
        assert!(!Beta.accepts(&Nightly));
        assert!(Nightly.accepts(&Stable) && Nightly.accepts(&Beta));
        let custom = Channel::parse("internal");
        assert!(custom.accepts(&Channel::parse("internal")));
        assert!(!custom.accepts(&Stable));
        assert!(!Stable.accepts(&custom));
    }

    #[test]
    fn channel_switch_never_downgrades() {
        // Beta 2.0 installed, stable latest 1.9: wait, don't downgrade.
        let s = assess_channel_switch(
            &Channel::Beta,
            &Channel::Stable,
            &v("2.0.0"),
            Some(&v("1.9.0")),
        );
        assert!(matches!(s, ChannelSwitch::WaitForCatchUp { .. }));
        // Stable caught up.
        let s = assess_channel_switch(
            &Channel::Beta,
            &Channel::Stable,
            &v("2.0.0"),
            Some(&v("2.0.0")),
        );
        assert_eq!(s, ChannelSwitch::Seamless);
        let s = assess_channel_switch(&Channel::Stable, &Channel::Nightly, &v("1.0.0"), None);
        assert_eq!(s, ChannelSwitch::MoreFrequent);
        let s = assess_channel_switch(&Channel::Beta, &Channel::Stable, &v("2.0.0"), None);
        assert_eq!(s, ChannelSwitch::UnknownTarget);
    }

    #[test]
    fn policy_pin_skip_hold_channel() {
        let o = offer("crabby-notes", "1.0.0", "1.2.0");
        let mut policy = UpdatePolicy::default();
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 100),
            OfferDecision::Offer
        );
        // Wrong-channel manifest is not acted on.
        assert!(matches!(
            evaluate_offer(&o, &Channel::Beta, &policy, 100),
            OfferDecision::ChannelMismatch { .. }
        ));
        // Pin below the offer holds it; pin at the offer allows it.
        policy.pinned.insert("crabby-notes".into(), v("1.1.0"));
        assert!(matches!(
            evaluate_offer(&o, &Channel::Stable, &policy, 100),
            OfferDecision::Pinned { .. }
        ));
        policy.pinned.insert("crabby-notes".into(), v("1.2.0"));
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 100),
            OfferDecision::Offer
        );
        policy.pinned.clear();
        // Skipping 1.2.0 does not skip 1.3.0.
        policy.skipped.insert("crabby-notes".into(), v("1.2.0"));
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 100),
            OfferDecision::SkippedVersion
        );
        assert_eq!(
            evaluate_offer(
                &offer("crabby-notes", "1.0.0", "1.3.0"),
                &Channel::Stable,
                &policy,
                100
            ),
            OfferDecision::Offer
        );
        policy.skipped.clear();
        policy.hold_until_unix = Some(200);
        assert!(matches!(
            evaluate_offer(&o, &Channel::Stable, &policy, 100),
            OfferDecision::Held { until_unix: 200 }
        ));
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 200),
            OfferDecision::Offer
        );
    }

    #[test]
    fn security_floor_overrides_deferral_not_channel() {
        // Installed 1.0.0, floor 1.1.0, available 1.2.0, with
        // every deferral active at once: pin, skip, hold, wave.
        let mut o = offer("crabby-notes", "1.0.0", "1.2.0");
        o.security_floor = Some(v("1.1.0"));
        let mut policy = UpdatePolicy {
            device_id: "device-42".into(),
            rollout_percent: 0,
            hold_until_unix: Some(200),
            ..Default::default()
        };
        policy.pinned.insert("crabby-notes".into(), v("1.0.0"));
        policy.skipped.insert("crabby-notes".into(), v("1.2.0"));
        let decision = evaluate_offer(&o, &Channel::Stable, &policy, 100);
        assert_eq!(
            decision,
            OfferDecision::SecurityUpdate { floor: v("1.1.0") }
        );
        assert!(decision.is_offer());
        assert!(decision.label().contains("below the v1.1.0 floor"));
        // Wrong channel still wins: not our manifest to act on.
        assert!(matches!(
            evaluate_offer(&o, &Channel::Beta, &policy, 100),
            OfferDecision::ChannelMismatch { .. }
        ));
        // At the floor the same deferrals apply normally again.
        let mut at_floor = offer("crabby-notes", "1.1.0", "1.2.0");
        at_floor.security_floor = Some(v("1.1.0"));
        assert!(matches!(
            evaluate_offer(&at_floor, &Channel::Stable, &policy, 100),
            OfferDecision::Pinned { .. }
        ));
    }

    #[test]
    fn revoked_installed_overrides_deferral_not_channel() {
        let mut o = offer("com.crabbyfiles.files", "0.1.3", "0.1.4");
        o.installed_revocation = Some("data loss on save".into());
        // Pin, skip, hold, and a 0% wave all defer a normal
        // offer; none defers escaping a yanked build.
        let mut policy = UpdatePolicy {
            rollout_percent: 0,
            device_id: "demo-device-0001".into(),
            hold_until_unix: Some(2_000),
            ..UpdatePolicy::default()
        };
        policy.pinned.insert(o.app_id.clone(), v("0.1.3"));
        policy.skipped.insert(o.app_id.clone(), v("0.1.4"));
        let d = evaluate_offer(&o, &Channel::Stable, &policy, 1_000);
        assert!(d.is_offer());
        assert!(matches!(d, OfferDecision::RevokedInstalled { .. }));
        assert!(d.label().contains("data loss on save"));
        // Channel mismatch still wins: a wrong-channel manifest
        // is not ours to act on, revocation included.
        let d = evaluate_offer(&o, &Channel::Nightly, &policy, 1_000);
        assert!(matches!(d, OfferDecision::ChannelMismatch { .. }));
    }

    #[test]
    fn rollback_onto_revoked_target_is_refused() {
        // Publisher re-issues v1.1.0 as the rollback target but
        // the same signed entry yanks it: never plan onto it,
        // even with verification, consent, and data-risk ack.
        let mut manifest = manifest_with("1.1.0");
        manifest.entries[0].revoked = vec![crate::RevokedVersion {
            version: v("1.1.0"),
            reason: "data loss on save".into(),
        }];
        let err = plan_rollback(
            "crabby-notes",
            &v("1.2.0"),
            &v("1.1.0"),
            &manifest,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(err, RollbackRefusal::TargetRevoked { .. }));
        assert!(err.label().contains("data loss on save"));
        // The same target without the yank plans normally, and
        // a yank of an even older build does not block it.
        manifest.entries[0].revoked = vec![crate::RevokedVersion {
            version: v("1.0.0"),
            reason: "compromised artifact".into(),
        }];
        assert!(plan_rollback(
            "crabby-notes",
            &v("1.2.0"),
            &v("1.1.0"),
            &manifest,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .is_ok());
    }

    #[test]
    fn rollout_bucket_is_deterministic_and_gated() {
        let bucket = rollout_bucket("crabby-notes", "device-42");
        assert_eq!(bucket, rollout_bucket("crabby-notes", "device-42"));
        assert!(bucket < 100);
        let o = offer("crabby-notes", "1.0.0", "1.2.0");
        let mut policy = UpdatePolicy {
            device_id: "device-42".into(),
            rollout_percent: 0,
            ..Default::default()
        };
        assert!(matches!(
            evaluate_offer(&o, &Channel::Stable, &policy, 0),
            OfferDecision::DeferredRollout { percent: 0, .. }
        ));
        policy.rollout_percent = 100;
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 0),
            OfferDecision::Offer
        );
        // Exactly at the bucket boundary the device is included.
        policy.rollout_percent = bucket + 1;
        assert_eq!(
            evaluate_offer(&o, &Channel::Stable, &policy, 0),
            OfferDecision::Offer
        );
        if bucket > 0 {
            policy.rollout_percent = bucket;
            assert!(matches!(
                evaluate_offer(&o, &Channel::Stable, &policy, 0),
                OfferDecision::DeferredRollout { .. }
            ));
        }
    }

    fn manifest_with(version: &str) -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![ManifestEntry {
                app_id: "crabby-notes".into(),
                version: v(version),
                size_bytes: 1234,
                sha256_hex: "ab".repeat(32),
                url: "https://example.invalid/notes.bin".into(),
                release_notes: String::new(),
                deltas: Vec::new(),
                security_floor: None,
                revoked: Vec::new(),
                depends_on: Vec::new(),
                conflicts_with: Vec::new(),
                range_relations: Vec::new(),
            }],
        }
    }

    #[test]
    fn rollback_requires_verified_signed_target_and_consent() {
        let m = manifest_with("1.1.0");
        let plan = |verified, confirmed, ack| {
            plan_rollback(
                "crabby-notes",
                &v("1.2.0"),
                &v("1.1.0"),
                &m,
                verified,
                &Channel::Stable,
                confirmed,
                ack,
            )
        };
        assert_eq!(
            plan(false, true, true),
            Err(RollbackRefusal::ManifestNotVerified)
        );
        assert_eq!(plan(true, false, true), Err(RollbackRefusal::NotConfirmed));
        assert_eq!(
            plan(true, true, false),
            Err(RollbackRefusal::DataRiskNotAcknowledged)
        );
        let ok = plan(true, true, true).expect("plannable rollback");
        assert_eq!(ok.size_bytes, 1234);
        assert!(ok.warnings.iter().any(|w| w.contains("back up")));

        // Target the signed manifest does not list: refused, even
        // though the user asked for it by name.
        let err = plan_rollback(
            "crabby-notes",
            &v("1.2.0"),
            &v("1.0.0"),
            &m,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(err, RollbackRefusal::TargetNotInManifest { .. }));

        // Same/newer target is not a rollback.
        let err = plan_rollback(
            "crabby-notes",
            &v("1.1.0"),
            &v("1.1.0"),
            &m,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(err, RollbackRefusal::TargetNotOlder { .. }));
    }

    #[test]
    fn chief2141_stable_channel_never_offers_prerelease() {
        // A prerelease candidate in a stable manifest is a
        // publisher/channel inconsistency: a stable device must
        // not be offered it silently, even as a security or
        // revoked-installed escape (channel semantics outrank
        // deferral overrides, like ChannelMismatch). Beta,
        // nightly, and custom devices opted into prereleases.
        let o = offer("crabby-notes", "1.0.0", "2.0.0-rc1");
        let policy = UpdatePolicy::default();
        let d = evaluate_offer(&o, &Channel::Stable, &policy, 100);
        assert!(!d.is_offer(), "{d:?}");
        assert!(d.label().contains("prerelease"), "{}", d.label());
        let mut urgent = o.clone();
        urgent.security_floor = Some(v("1.5.0"));
        urgent.installed_revocation = Some("yanked".into());
        assert!(!evaluate_offer(&urgent, &Channel::Stable, &policy, 100).is_offer());
        for channel in [Channel::Beta, Channel::Nightly, Channel::parse("internal")] {
            let p = UpdatePolicy {
                channel: channel.clone(),
                ..Default::default()
            };
            assert_eq!(
                evaluate_offer(&o, &channel, &p, 100),
                OfferDecision::Offer,
                "{channel:?}"
            );
        }
        // The stable release of the same version is offered.
        assert_eq!(
            evaluate_offer(
                &offer("crabby-notes", "1.0.0", "2.0.0"),
                &Channel::Stable,
                &policy,
                100
            ),
            OfferDecision::Offer
        );
    }

    #[test]
    fn chief2141_rollout_fails_closed_without_device_or_valid_percent() {
        // Partial wave + no device id: bucketing the empty id
        // would silently include/exclude every such device as
        // one bucket. Fail closed at the evaluator, not only
        // in build_update_plan. Security escapes still offer.
        let o = offer("crabby-notes", "1.0.0", "1.2.0");
        let policy = UpdatePolicy {
            rollout_percent: 99,
            device_id: String::new(),
            ..Default::default()
        };
        let d = evaluate_offer(&o, &Channel::Stable, &policy, 100);
        assert!(!d.is_offer(), "{d:?}");
        assert!(d.label().contains("device"), "{}", d.label());
        let mut urgent = o.clone();
        urgent.security_floor = Some(v("1.1.0"));
        assert!(evaluate_offer(&urgent, &Channel::Stable, &policy, 100).is_offer());
        // A percent over 100 is not a wave; clamping it to 100
        // would silently bypass staging entirely.
        let policy = UpdatePolicy {
            rollout_percent: 200,
            device_id: "device-42".into(),
            ..Default::default()
        };
        let d = evaluate_offer(&o, &Channel::Stable, &policy, 100);
        assert!(!d.is_offer(), "{d:?}");
        assert!(d.label().contains("200"), "{}", d.label());
    }

    #[test]
    fn chief2141_rollback_refuses_invalid_manifest_artifact() {
        // manifest_verified=true must not bless a caller-built
        // manifest no signed manifest could carry: zero size,
        // malformed hash, or plain-http artifact URL. The
        // install planner already re-validates; rollback must
        // fail closed the same way (hash mismatch / missing
        // artifact surface, before any download).
        for mutate in [
            (|m: &mut Manifest| m.entries[0].size_bytes = 0) as fn(&mut Manifest),
            |m: &mut Manifest| m.entries[0].sha256_hex = "not-a-hash".into(),
            |m: &mut Manifest| m.entries[0].url = "http://example.invalid/notes.bin".into(),
            |m: &mut Manifest| m.rollout_percent = Some(200),
        ] {
            let mut m = manifest_with("1.1.0");
            mutate(&mut m);
            let err = plan_rollback(
                "crabby-notes",
                &v("1.2.0"),
                &v("1.1.0"),
                &m,
                true,
                &Channel::Stable,
                true,
                true,
            )
            .unwrap_err();
            assert!(err.label().contains("invalid"), "{}", err.label());
        }
        // Uppercase hash spelling is normalized in the plan so
        // downstream exact comparisons see canonical form.
        let mut m = manifest_with("1.1.0");
        m.entries[0].sha256_hex = "AB".repeat(32);
        let plan = plan_rollback(
            "crabby-notes",
            &v("1.2.0"),
            &v("1.1.0"),
            &m,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .unwrap();
        assert_eq!(plan.sha256_hex, "ab".repeat(32));
        // Rolling back onto a prerelease is explicit-consent
        // territory, but the plan must name it.
        let m = manifest_with("1.1.0-rc1");
        let plan = plan_rollback(
            "crabby-notes",
            &v("1.2.0"),
            &v("1.1.0-rc1"),
            &m,
            true,
            &Channel::Stable,
            true,
            true,
        )
        .unwrap();
        assert!(
            plan.warnings.iter().any(|w| w.contains("prerelease")),
            "{:?}",
            plan.warnings
        );
    }

    #[test]
    fn version_history_roundtrip_and_known_good() {
        let mut h = VersionHistory::default();
        h.record(v("1.0.0"), 100, true);
        h.record(v("1.1.0"), 200, true);
        h.record(v("1.2.0"), 300, false);
        assert_eq!(
            h.last_known_good_before(&v("1.2.0")).unwrap().version,
            v("1.1.0")
        );
        let decoded = VersionHistory::decode(&h.encode()).unwrap();
        assert_eq!(decoded, h);
        assert!(VersionHistory::decode("1.0.0|soon|1\n").is_err());
        assert!(VersionHistory::decode("1.0.0|100|yes\n").is_err());
        assert!(VersionHistory::decode("garbage\n").is_err());
    }
}
