//! Compose delivery-options model: the user-facing half of
//! [`crate::SmtpSendOptions`] (DSN RFC 3461, REQUIRETLS
//! RFC 8689, FUTURERELEASE RFC 4865, DELIVERBY RFC 2852,
//! MT-PRIORITY RFC 6710).
//!
//! The form wraps a full `SmtpSendOptions` so values set
//! elsewhere (a restored draft, a future dialog field) are
//! preserved, not flattened to the chip presets: toggling
//! one chip only touches its own fields. Chips cycle the
//! common choices; the underlying options remain the exact
//! protocol values, validated by
//! [`SmtpSendOptions::validate`] before queueing and again
//! at send time. Nothing here contacts a server: if the
//! submission server does not advertise a requested
//! extension, the send is refused by name and the mail
//! stays queued (never silently downgraded).

use crate::protocol::{
    DeliverBy, DeliverByMode, DsnNotify, DsnRet, FutureRelease, SmtpSendOptions,
};

/// Hold presets cycled by the compose chip (seconds).
pub const HOLD_PRESETS: [u64; 3] = [3600, 4 * 3600, 24 * 3600];
/// Deliver-by presets cycled by the compose chip (seconds,
/// return mode): 1 hour, 1 day, 3 days.
pub const DELIVER_BY_PRESETS: [i64; 3] = [3600, 24 * 3600, 3 * 24 * 3600];
/// Priority presets cycled by the compose chip.
pub const PRIORITY_PRESETS: [i8; 3] = [5, -5, 0];

/// Chip indices in compose order.
pub const CHIP_DSN: usize = 0;
pub const CHIP_REQUIRE_TLS: usize = 1;
pub const CHIP_PRIORITY: usize = 2;
pub const CHIP_HOLD: usize = 3;
pub const CHIP_DELIVER_BY: usize = 4;
pub const CHIP_COUNT: usize = 5;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryOptionsForm {
    pub options: SmtpSendOptions,
}

impl DeliveryOptionsForm {
    pub fn from_options(options: SmtpSendOptions) -> Self {
        Self { options }
    }

    /// Seed from a draft's persisted options text. A corrupt
    /// record yields the default form plus the parse error,
    /// so the caller can name it instead of guessing.
    pub fn from_draft_text(text: Option<&str>) -> (Self, Option<String>) {
        match text {
            None => (Self::default(), None),
            Some(text) => match SmtpSendOptions::parse(text) {
                Ok(options) => (Self::from_options(options), None),
                Err(e) => (Self::default(), Some(e.to_string())),
            },
        }
    }

    /// Persisted form for the draft: `None` when nothing is
    /// requested, so plain drafts stay byte-identical.
    pub fn draft_text(&self) -> Option<String> {
        if self.options.is_default() {
            None
        } else {
            Some(self.options.serialize())
        }
    }

    pub fn chip_on(&self, chip: usize) -> bool {
        match chip {
            CHIP_DSN => self.options.wants_dsn(),
            CHIP_REQUIRE_TLS => self.options.require_tls,
            CHIP_PRIORITY => self.options.mt_priority.is_some(),
            CHIP_HOLD => self.options.future_release.is_some(),
            CHIP_DELIVER_BY => self.options.deliver_by.is_some(),
            _ => false,
        }
    }

    pub fn chip_label(&self, chip: usize) -> String {
        match chip {
            CHIP_DSN => {
                if self.options.wants_dsn() {
                    "DSN on".into()
                } else {
                    "DSN".into()
                }
            }
            CHIP_REQUIRE_TLS => {
                if self.options.require_tls {
                    "Require TLS on".into()
                } else {
                    "Require TLS".into()
                }
            }
            CHIP_PRIORITY => match self.options.mt_priority {
                None => "Priority".into(),
                Some(p) if p > 0 => format!("Priority high ({p})"),
                Some(p) if p < 0 => format!("Priority low ({p})"),
                Some(_) => "Priority normal (0)".into(),
            },
            CHIP_HOLD => match &self.options.future_release {
                None => "Hold".into(),
                Some(FutureRelease::HoldFor(secs)) => {
                    format!("Hold {}", duration_label(*secs as i64))
                }
                Some(FutureRelease::HoldUntil(when)) => format!("Hold until {when}"),
            },
            CHIP_DELIVER_BY => match &self.options.deliver_by {
                None => "Deadline".into(),
                Some(by) => format!(
                    "Deadline {} ({})",
                    duration_label(by.seconds),
                    match by.mode {
                        DeliverByMode::Return => "return",
                        DeliverByMode::Notify => "notify",
                    }
                ),
            },
            _ => String::new(),
        }
    }

    /// Accessibility label naming the chip and its state.
    pub fn chip_a11y_label(&self, chip: usize) -> String {
        let name = match chip {
            CHIP_DSN => "Delivery status notifications",
            CHIP_REQUIRE_TLS => "Require TLS on every relay",
            CHIP_PRIORITY => "Message priority",
            CHIP_HOLD => "Hold before delivery",
            CHIP_DELIVER_BY => "Delivery deadline",
            _ => "Delivery option",
        };
        format!("{name}: {}", self.chip_label(chip))
    }

    /// Apply one chip click. DSN/Require-TLS toggle; the
    /// rest cycle presets then off. Returns the honest
    /// compose note for the new state.
    pub fn apply_chip(&mut self, chip: usize) -> String {
        match chip {
            CHIP_DSN => {
                if self.options.wants_dsn() {
                    self.options.dsn_notify = None;
                    self.options.dsn_ret = None;
                    self.options.dsn_envid = None;
                    self.options.dsn_orcpt = false;
                } else {
                    self.options.dsn_notify = Some(DsnNotify::success_and_failure());
                    self.options.dsn_ret = Some(DsnRet::Headers);
                    self.options.dsn_orcpt = true;
                }
            }
            CHIP_REQUIRE_TLS => {
                self.options.require_tls = !self.options.require_tls;
            }
            CHIP_PRIORITY => {
                self.options.mt_priority = cycle(self.options.mt_priority, &PRIORITY_PRESETS);
            }
            CHIP_HOLD => {
                let current = match &self.options.future_release {
                    Some(FutureRelease::HoldFor(secs)) => Some(*secs),
                    _ => None,
                };
                // A HOLDUNTIL set elsewhere cycles to off
                // first, never silently rewritten to a preset.
                self.options.future_release = if matches!(
                    self.options.future_release,
                    Some(FutureRelease::HoldUntil(_))
                ) {
                    None
                } else {
                    cycle(current, &HOLD_PRESETS).map(FutureRelease::HoldFor)
                };
            }
            CHIP_DELIVER_BY => {
                let current = self.options.deliver_by.map(|by| by.seconds);
                self.options.deliver_by =
                    cycle(current, &DELIVER_BY_PRESETS).map(|seconds| DeliverBy {
                        seconds,
                        mode: DeliverByMode::Return,
                        trace: false,
                    });
            }
            _ => {}
        }
        self.summary()
    }

    /// One-line honest summary for the compose note. Names
    /// the server-advertisement gate so a queued option is
    /// never mistaken for a guarantee.
    pub fn summary(&self) -> String {
        if self.options.is_default() {
            return "Delivery options off: plain submission.".into();
        }
        format!(
            "Delivery options: {}. Sent only if the server advertises each extension; otherwise the mail stays queued with the refusal named.",
            self.options.describe()
        )
    }
}

fn cycle<T: Copy + PartialEq>(current: Option<T>, presets: &[T]) -> Option<T> {
    match current {
        None => presets.first().copied(),
        Some(value) => match presets.iter().position(|p| *p == value) {
            Some(i) if i + 1 < presets.len() => Some(presets[i + 1]),
            _ => None,
        },
    }
}

fn duration_label(seconds: i64) -> String {
    if seconds % (24 * 3600) == 0 && seconds != 0 {
        let days = seconds / (24 * 3600);
        if days == 1 {
            "1 day".into()
        } else {
            format!("{days} days")
        }
    } else if seconds % 3600 == 0 && seconds != 0 {
        let hours = seconds / 3600;
        if hours == 1 {
            "1 hour".into()
        } else {
            format!("{hours} hours")
        }
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chips_toggle_and_cycle_back_to_plain() {
        let mut form = DeliveryOptionsForm::default();
        assert_eq!(form.draft_text(), None);
        for chip in 0..CHIP_COUNT {
            form.apply_chip(chip);
            assert!(form.chip_on(chip), "chip {chip} on");
        }
        assert!(form.options.validate().is_ok());
        assert!(form.draft_text().is_some());
        // DSN + TLS toggle off in one click; cycles need
        // preset-count clicks to return to off.
        form.apply_chip(CHIP_DSN);
        form.apply_chip(CHIP_REQUIRE_TLS);
        for _ in 0..3 {
            form.apply_chip(CHIP_PRIORITY);
            form.apply_chip(CHIP_HOLD);
            form.apply_chip(CHIP_DELIVER_BY);
        }
        assert!(form.options.is_default(), "{:?}", form.options);
        assert_eq!(form.draft_text(), None);
    }

    #[test]
    fn exotic_values_survive_unrelated_chip() {
        let options = SmtpSendOptions {
            dsn_envid: Some("order-42;eu".into()),
            future_release: Some(FutureRelease::HoldUntil("2030-01-01T00:00:00Z".into())),
            deliver_by: Some(DeliverBy {
                seconds: -60,
                mode: DeliverByMode::Notify,
                trace: true,
            }),
            mt_priority: Some(9),
            ..Default::default()
        };
        let mut form = DeliveryOptionsForm::from_options(options.clone());
        form.apply_chip(CHIP_REQUIRE_TLS);
        assert_eq!(form.options.dsn_envid, options.dsn_envid);
        assert_eq!(form.options.future_release, options.future_release);
        assert_eq!(form.options.deliver_by, options.deliver_by);
        assert_eq!(form.options.mt_priority, Some(9));
        // Hold chip first clears HOLDUNTIL, never rewrites it.
        form.apply_chip(CHIP_HOLD);
        assert_eq!(form.options.future_release, None);
        // Round trip through draft text is exact.
        let (back, err) = DeliveryOptionsForm::from_draft_text(form.draft_text().as_deref());
        assert_eq!(err, None);
        assert_eq!(back.options, form.options);
    }

    #[test]
    fn corrupt_draft_text_is_named_not_guessed() {
        let (form, err) = DeliveryOptionsForm::from_draft_text(Some("v1;bogus=1"));
        assert!(form.options.is_default());
        assert!(err.is_some());
    }
}
