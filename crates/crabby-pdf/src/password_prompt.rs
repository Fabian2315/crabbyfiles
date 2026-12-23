//! Password-prompt state machine for the PDF GUI.
//!
//! The model (`Document::open_bytes_with_password` /
//! `open_path_with_password`) already authenticates encrypted
//! PDFs. This module is the GUI-side contract around it: one
//! modal prompt carrying the pending open, a masked input
//! buffer, a wrong-password error state with retry, and
//! cancel. It mirrors the Archive app's prompt
//! (`crabby-archive::password_prompt`) so both suite apps
//! behave identically.
//!
//! Retention rules (the point of the type):
//! - The typed password lives only in this struct's buffer.
//!   It is never logged, persisted, put in a status string or
//!   a recent-files entry, or exposed through `Debug` (the
//!   impl is hand-written and redacted).
//! - [`PasswordPrompt::take_password`] hands the bytes to the
//!   caller for exactly one model call and scrubs the buffer;
//!   the caller scrubs its copy after the call
//!   ([`scrub_password`]). A rejected attempt therefore starts
//!   from an empty field, and a successful one leaves nothing
//!   behind: opening the same protected PDF again prompts
//!   again (the decrypted document stays readable in memory,
//!   but the password itself is gone).
//! - Cancel and drop scrub the buffer too (best-effort: the
//!   bytes are overwritten before the allocation is released;
//!   this is not a guarantee against a hostile process reading
//!   freed memory, and is not claimed as one).
//!
//! Typed text is submitted as its UTF-8 bytes. That is the
//! spec encoding for R5/R6; for legacy R2-R4 files whose
//! password was set with non-ASCII PDFDocEncoding characters
//! the bytes may differ (see the `decrypt` module docs).

use crate::document::OpenError;

/// Cap on typed password length. Real PDF passwords are far
/// shorter; the cap keeps a stuck key / huge paste from
/// growing the buffer without bound.
pub const MAX_PASSWORD_CHARS: usize = 1024;

/// Best-effort overwrite of password bytes before release.
pub fn scrub_password(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Whether `err` is the model asking for a password (encrypted
/// with a non-empty user password, empty password tried). The
/// GUI prompts on exactly this; unsupported handlers (PubSec
/// and friends) fail with a parse error naming the reason and
/// must NOT prompt for a password that cannot help.
pub fn password_required(err: &OpenError) -> bool {
    matches!(err, OpenError::PasswordRequired)
}

/// Whether `err` means the supplied password was rejected.
/// `WrongPassword` is the non-empty case; an empty submission
/// against a file that needs a password comes back as
/// `PasswordRequired` (the model maps a failed empty password
/// to that), and from the prompt's side it is just as much a
/// rejected attempt. The GUI keeps the prompt open with this
/// error for retry; any other failure closes the prompt and
/// is reported as-is.
pub fn password_rejected(err: &OpenError) -> bool {
    matches!(err, OpenError::WrongPassword | OpenError::PasswordRequired)
}

/// One modal password prompt plus the open waiting on it.
/// `A` is the GUI's pending-open type (a path, or in-memory
/// bytes for the QA sample); the prompt itself only carries
/// it, never the password alongside it.
pub struct PasswordPrompt<A> {
    action: Option<A>,
    /// Dialog heading, e.g. "Password required".
    pub title: String,
    /// What is protected and what will happen, e.g.
    /// "taxes.pdf is password-protected." Never contains the
    /// password.
    pub detail: String,
    input: String,
    error: Option<String>,
    attempts: u32,
    /// Characters dropped from the current input (controls
    /// and past the length cap), so the GUI can say the
    /// submitted password is not what was pasted.
    dropped_input: usize,
}

impl<A> PasswordPrompt<A> {
    pub fn new(action: A, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            action: Some(action),
            title: title.into(),
            detail: detail.into(),
            input: String::new(),
            error: None,
            attempts: 0,
            dropped_input: 0,
        }
    }

    pub fn action(&self) -> &A {
        self.action.as_ref().expect("action present until cancel")
    }

    /// Failed submissions so far (0 on first showing).
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Wrong-password message from the last attempt, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    pub fn char_count(&self) -> usize {
        self.input.chars().count()
    }

    /// Characters dropped while typing/pasting the current
    /// input (control characters, past the length cap).
    /// Reset when the password is taken or rejected.
    pub fn dropped_input(&self) -> usize {
        self.dropped_input
    }

    /// The only rendering of the input the GUI may draw: one
    /// bullet per character, never the characters themselves.
    pub fn masked(&self) -> String {
        "\u{2022}".repeat(self.char_count())
    }

    /// Append typed/pasted text. Control characters (including
    /// newlines from a paste) are dropped, so Enter/Tab can
    /// never sneak into the password; length is capped.
    pub fn push_str(&mut self, text: &str) {
        // Count once: recounting per pushed char made a
        // large paste quadratic in the cap.
        let mut count = self.char_count();
        let total = text.chars().count();
        for (idx, ch) in text.chars().enumerate() {
            // Bidi/format spoofing chars are invisible in
            // the masked field yet change the submitted
            // bytes: drop and count them like controls.
            let spoofing_format = matches!(ch,
        '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
        | '\u{feff}');
            if ch.is_control() || spoofing_format {
                self.dropped_input = self.dropped_input.saturating_add(1);
                continue;
            }
            if count >= MAX_PASSWORD_CHARS {
                // Count the rest as dropped, never silently
                // truncate a pasted password.
                self.dropped_input = self.dropped_input.saturating_add(total - idx);
                break;
            }
            self.input.push(ch);
            count += 1;
        }
    }

    pub fn backspace(&mut self) {
        // Scrub the last character's bytes before truncating,
        // so a deleted character does not linger in the
        // allocation past the new length. (Zero bytes are valid
        // UTF-8, so the string stays well-formed throughout.)
        if let Some((start, ch)) = self.input.char_indices().next_back() {
            let end = start + ch.len_utf8();
            let buf = unsafe { self.input.as_bytes_mut() };
            scrub_password(&mut buf[start..end]);
            self.input.truncate(start);
        }
    }

    fn scrub_input(&mut self) {
        let buf = unsafe { self.input.as_bytes_mut() };
        scrub_password(buf);
        self.input.clear();
    }

    /// Take the password bytes for one model call, scrubbing
    /// the prompt's buffer and clearing any prior error. The
    /// prompt (and its pending open) stays alive so a
    /// wrong-password result can [`reject`](Self::reject) back
    /// into it for retry; on success the caller drops it.
    /// Empty input is a real submission (it is rejected like
    /// any wrong password, since the prompt only shows when
    /// the empty password already failed), not a cancel.
    pub fn take_password(&mut self) -> Vec<u8> {
        let bytes = self.input.as_bytes().to_vec();
        self.scrub_input();
        self.error = None;
        self.dropped_input = 0;
        bytes
    }

    /// Record a rejected attempt: error state shown, input
    /// already empty (taken), attempt counted. Returns the
    /// attempt count for status text.
    pub fn reject(&mut self, message: impl Into<String>) -> u32 {
        self.scrub_input();
        self.dropped_input = 0;
        self.attempts = self.attempts.saturating_add(1);
        self.error = Some(message.into());
        self.attempts
    }

    /// Cancel: scrub and hand the pending open back so the
    /// caller can report honestly what did not happen.
    pub fn cancel(mut self) -> A {
        self.scrub_input();
        self.action.take().expect("action present until cancel")
    }
}

impl<A> Drop for PasswordPrompt<A> {
    fn drop(&mut self) {
        self.scrub_input();
    }
}

impl<A> std::fmt::Debug for PasswordPrompt<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordPrompt")
            .field("title", &self.title)
            .field("attempts", &self.attempts)
            .field("has_error", &self.error.is_some())
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::Document;

    fn prompt() -> PasswordPrompt<&'static str> {
        PasswordPrompt::new(
            "locked.pdf",
            "Password required",
            "locked.pdf is protected.",
        )
    }

    #[test]
    fn masking_never_shows_the_password() {
        let mut p = prompt();
        p.push_str("correct horse");
        assert_eq!(p.char_count(), 13);
        assert_eq!(p.masked(), "\u{2022}".repeat(13));
        assert!(!p.masked().contains("correct"));
        // Debug is redacted too (logs/status can never leak it).
        let dbg = format!("{p:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("correct"), "{dbg}");
        // Multi-byte characters mask as one bullet each.
        p.push_str("é🔑");
        assert_eq!(p.masked().chars().count(), 15);
    }

    #[test]
    fn submit_takes_bytes_and_leaves_nothing_retained() {
        let mut p = prompt();
        p.push_str("hunter2");
        let mut bytes = p.take_password();
        assert_eq!(bytes, b"hunter2");
        // Buffer scrubbed/emptied: a second take gets nothing,
        // and the field renders empty.
        assert!(p.is_empty());
        assert_eq!(p.masked(), "");
        assert!(p.take_password().is_empty());
        scrub_password(&mut bytes);
        assert!(bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn wrong_password_reject_keeps_prompt_for_retry() {
        let mut p = prompt();
        p.push_str("wrong");
        let _ = p.take_password();
        assert_eq!(p.reject("Wrong password. Try again."), 1);
        assert_eq!(p.attempts(), 1);
        assert_eq!(p.error(), Some("Wrong password. Try again."));
        assert!(p.is_empty(), "retry starts from an empty field");
        assert_eq!(*p.action(), "locked.pdf", "pending open survives retry");
        // Retry with the right password clears the error.
        p.push_str("right");
        assert_eq!(p.take_password(), b"right");
        assert_eq!(p.error(), None);
        assert_eq!(p.attempts(), 1);
    }

    #[test]
    fn cancel_returns_action_and_discards_input() {
        let mut p = prompt();
        p.push_str("never used");
        assert_eq!(p.cancel(), "locked.pdf");
    }

    #[test]
    fn editing_filters_controls_and_caps_length() {
        let mut p = prompt();
        p.push_str("a\nb\tc\r");
        assert_eq!(p.take_password(), b"abc");
        p.push_str(&"x".repeat(MAX_PASSWORD_CHARS + 50));
        assert_eq!(p.char_count(), MAX_PASSWORD_CHARS);
        p.backspace();
        assert_eq!(p.char_count(), MAX_PASSWORD_CHARS - 1);
        // Backspace on empty is a no-op, not a panic.
        let mut q = prompt();
        q.backspace();
        assert!(q.is_empty());
    }

    #[test]
    fn empty_password_is_a_submission_not_a_cancel() {
        let mut p = prompt();
        assert!(p.take_password().is_empty());
        assert_eq!(*p.action(), "locked.pdf");
    }

    #[test]
    fn error_classification_matches_model_errors() {
        assert!(password_required(&OpenError::PasswordRequired));
        assert!(password_rejected(&OpenError::PasswordRequired));
        assert!(password_rejected(&OpenError::WrongPassword));
        assert!(!password_required(&OpenError::WrongPassword));
        // Unsupported handlers / corrupt files must not prompt
        // and must not be retried as a wrong password.
        for err in [
            OpenError::Parse("unsupported security handler".into()),
            OpenError::NotPdf,
            OpenError::TooLarge(1),
        ] {
            assert!(!password_required(&err), "{err}");
            assert!(!password_rejected(&err), "{err}");
        }
    }

    #[test]
    fn prompt_round_trip_against_locked_sample() {
        // End to end at the state-machine level: model asks,
        // wrong (and empty) passwords reject, right password
        // opens, and nothing is retained for the next open.
        let bytes = crate::sample::password_sample_pdf();
        let err = Document::open_bytes(&bytes).err().expect("locked");
        assert!(password_required(&err), "{err}");

        let mut p = PasswordPrompt::new(bytes.clone(), "Password required", "locked sample");
        // Empty submission is a rejected attempt, not a cancel.
        let mut pw = p.take_password();
        let err = Document::open_bytes_with_password(p.action(), &pw)
            .err()
            .expect("rejected");
        scrub_password(&mut pw);
        assert!(password_rejected(&err), "{err}");
        assert_eq!(p.reject("Wrong password. Try again."), 1);

        p.push_str("wrong-password");
        let mut pw = p.take_password();
        let err = Document::open_bytes_with_password(p.action(), &pw)
            .err()
            .expect("rejected");
        scrub_password(&mut pw);
        assert!(matches!(err, OpenError::WrongPassword), "{err}");
        assert_eq!(p.reject("Wrong password. Try again."), 2);
        assert!(p.is_empty());

        p.push_str("crabby-user");
        let mut pw = p.take_password();
        let doc = Document::open_bytes_with_password(p.action(), &pw).unwrap();
        scrub_password(&mut pw);
        assert_eq!(
            doc.encryption.as_ref().unwrap().authenticated_as,
            "user password"
        );
        assert!(p.is_empty());
        drop(p);
        // No retention: opening again without a password asks again.
        assert!(password_required(
            &Document::open_bytes(&bytes).err().expect("locked")
        ));
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_dropped_input_is_counted_not_silent() {
        // Over-cap and control characters are dropped; the
        // prompt must be able to say so instead of silently
        // submitting a different (truncated) password.
        let mut p = PasswordPrompt::new("x.pdf", "t", "d");
        p.push_str("ab\ncd");
        assert_eq!(p.dropped_input(), 1);
        p.push_str(&"x".repeat(MAX_PASSWORD_CHARS + 10));
        assert!(p.dropped_input() > 1, "dropped {}", p.dropped_input());
        assert_eq!(p.char_count(), MAX_PASSWORD_CHARS);
        // A fresh attempt starts with a clean count.
        let _ = p.take_password();
        assert_eq!(p.dropped_input(), 0);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_bidi_format_input_dropped_and_counted() {
        let mut p = PasswordPrompt::new((), "t", "d");
        p.push_str("ab\u{202e}cd");
        assert_eq!(p.char_count(), 4);
        assert_eq!(p.dropped_input(), 1);
        assert_eq!(p.take_password(), b"abcd");
    }
}
