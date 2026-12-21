//! Leap-19: six more terminal subsystems the crate did not have.
//!
//! The obvious Leap-19 candidates turned out to be already
//! modelled, so this batch deliberately does **not** redo them:
//! terminfo entries and `tparm` (`terminfo.rs`), kitty graphics
//! and sixel framing (`graphics.rs`), OSC 8 (`links.rs`,
//! `osc8_registry.rs`), OSC 133/633 shell integration
//! (`shell_integration.rs`), tmux control mode
//! (`tmux_control.rs`), kitty keyboard + `modifyOtherKeys`
//! (`keyboard.rs`), and synchronised output / DECRQM / DA
//! (`input.rs`, `mode_report.rs`, `capabilities.rs`,
//! `leap16::query_caps`). Leap-17/18 covered soft fonts, user
//! keys, the locator, media copy, VT52, ReGIS, Tektronix,
//! kitty OSC 21, iTerm2 host commands, legacy recordings and
//! DEC hardware. What remained is the next ring out — mostly
//! the multiplexer/legacy/DEC-reporting layer a program inside
//! tmux, screen or a VT420-class session can still emit:
//!
//! - [`mux_passthrough`] — tmux `DCS tmux; … ST` and GNU
//!   screen DCS passthrough: unwrap/wrap with ESC-doubling,
//!   nesting caps, inner-sequence classification and a policy
//!   gate, because passthrough is a stored-program-output
//!   channel straight to the outer terminal.
//! - [`termcap`] — the legacy termcap entry format
//!   (`name|alias:co#80:cl=\E[H:tc=…:`): strict parse,
//!   escape decoding, `tc=` inclusion resolution with cycle
//!   and depth caps, canonical re-encode, and a display
//!   sanitiser so a capability string cannot inject controls
//!   when it is shown or logged. `terminfo.rs` is the modern
//!   database; nothing spoke its predecessor.
//! - [`dec_tparm`] — DECREQTPARM (`CSI Ps x`) and its
//!   seven-field terminal-parameters report: parity, bits,
//!   DEC transmit/receive speed codes and clock multiplier.
//! - [`dec_tst`] — DECTST confidence tests (`CSI 2 ; Ps y`)
//!   as a *plan* behind a policy gate and a deterministic
//!   rate limiter. A self-test request from program output
//!   must never silently loop back a modem or printer port.
//! - [`dec_upss`] — DECRQUPSS (`CSI & u`) and the
//!   user-preferred supplemental set report/set
//!   (`DCS Ps ! u Dscs ST`), with charset-designator
//!   validation. `charset.rs` designates G0–G3; the UPSS is
//!   the separate user-preference slot nothing modelled.
//! - [`dec_display_extent`] — DECRQDE (`CSI " v`) and the
//!   DECRPDE displayed-extent report
//!   (`CSI Ph ; Pw ; Ptop ; Pleft ; Ppage " w`): parse,
//!   encode, answer-from-snapshot and extent geometry.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is length- and count-capped *before*
//! allocation (pre-allocation is `min(claimed, cap)`, never a
//! claimed length), parameters outside their documented
//! ranges are refused rather than clamped into a different
//! request, forged public-field structs are re-validated at
//! every entry point, products are capped as products,
//! arithmetic is checked or saturating, scans are linear,
//! nothing panics on arbitrary bytes, retained state is
//! bounded, and every `summary` is counts/shape only —
//! passthrough payloads, capability strings and designators
//! never appear in one. Where a module produces output bytes
//! from untrusted fields, the fields are validated or
//! escaped so no control character can be injected through
//! them.

/// Strict CSI parameter parser with an optional single
/// intermediate byte (e.g. the `$` in `CSI Ps $ u`, the `"`
/// in `CSI " v`, the `&` in `CSI & u`).
///
/// Accepts `ESC [` params [intermediate] final, where params
/// are `;`-separated decimals and an empty slot is `None`
/// ("use the default"). Returns `None` on any deviation:
/// wrong framing, a private marker (`?`, `>`, `=`, `<`, `!`),
/// a missing/unexpected intermediate, non-digit bytes,
/// over-long input, too many parameters, or a value above
/// `max_value`. Digits accumulate with checked arithmetic so
/// a 10^30 parameter is refused, not wrapped. The parameter
/// count is charged against `max_params` as slots are
/// scanned, before each push, so allocation is bounded by
/// the cap rather than by the input.
pub(crate) fn parse_csi_intermediate(
    bytes: &[u8],
    intermediate: Option<u8>,
    final_byte: u8,
    max_params: usize,
    max_value: u32,
) -> Option<Vec<Option<u32>>> {
    if bytes.len() < 3 || bytes.len() > 128 || max_params > 32 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'[' || bytes[bytes.len() - 1] != final_byte {
        return None;
    }
    let mut body = &bytes[2..bytes.len() - 1];
    match intermediate {
        Some(mark) => {
            if body.last() != Some(&mark) {
                return None;
            }
            body = &body[..body.len() - 1];
        }
        None => {
            if body.last().is_some_and(|b| (0x20..=0x2f).contains(b)) {
                return None;
            }
        }
    }
    if body
        .first()
        .is_some_and(|b| matches!(b, b'?' | b'>' | b'=' | b'<' | b'!'))
    {
        return None;
    }
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut params: Vec<Option<u32>> = Vec::new();
    for slot in body.split(|b| *b == b';') {
        if params.len() >= max_params {
            return None;
        }
        if slot.is_empty() {
            params.push(None);
            continue;
        }
        if slot.len() > 10 {
            return None;
        }
        let mut value: u32 = 0;
        for digit in slot {
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value
                .checked_mul(10)?
                .checked_add(u32::from(digit - b'0'))?;
            if value > max_value {
                return None;
            }
        }
        params.push(Some(value));
    }
    Some(params)
}

/// Fetch parameter `index`, substituting `default` for a
/// missing or empty slot.
pub(crate) fn param_or(params: &[Option<u32>], index: usize, default: u32) -> u32 {
    params.get(index).copied().flatten().unwrap_or(default)
}

/// Strip `ESC P … ESC \` (DCS … ST) framing, returning the
/// payload. The whole input must be exactly one DCS string
/// of at most `max_bytes`; a payload containing a bare `ESC`
/// that is not the final terminator, or any C0/C1 control
/// other than the framing, is refused by the callers that
/// care — this helper only checks framing and length, and
/// charges the length cap before any caller allocates.
pub(crate) fn dcs_payload(bytes: &[u8], max_bytes: usize) -> Option<&[u8]> {
    if bytes.len() < 4 || bytes.len() > max_bytes {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'P' {
        return None;
    }
    if bytes[bytes.len() - 2] != 0x1b || bytes[bytes.len() - 1] != b'\\' {
        return None;
    }
    Some(&bytes[2..bytes.len() - 2])
}

/// True when `bytes` contains no C0 control (other than
/// `ESC`, which callers handle structurally), no DEL and no
/// C1 control byte. Used to keep untrusted payloads from
/// smuggling controls into output we produce.
pub(crate) fn no_stray_controls(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == 0x1b || (0x20..=0x7e).contains(&b) || b >= 0xa0)
}

pub mod mux_passthrough {
    //! Multiplexer DCS passthrough: tmux and GNU screen.
    //!
    //! A program inside tmux that wants to talk to the *outer*
    //! terminal wraps its sequence as
    //! `ESC P tmux; <inner, every ESC doubled> ESC \`.
    //! GNU screen uses a plain DCS string:
    //! `ESC P <inner> ESC \` with the inner ESCs undoubled.
    //! Either way the inner bytes bypass the multiplexer's own
    //! parser and land on the host terminal, which makes this
    //! the classic stored-output injection channel: a log file
    //! `cat`ed inside tmux can otherwise set the host
    //! clipboard (OSC 52), retitle the window, or worse.
    //!
    //! This module only *models* the channel: strict
    //! unwrap/wrap, classification of the inner sequence,
    //! a risk tag for the OSC numbers that touch host state,
    //! and a policy gate deciding forward/deny. It never
    //! forwards anything itself.
    //!
    //! Strictness choices, all refuse-don't-repair:
    //! - the whole input must be exactly one passthrough
    //!   string; trailing bytes refuse the parse;
    //! - in tmux form a lone (undoubled) ESC is only legal as
    //!   half of the final ST — anything else refuses, because
    //!   accepting it would desynchronise our view of where
    //!   the inner sequence ends from tmux's;
    //! - the inner payload must be exactly one well-formed
    //!   sequence (OSC/CSI/APC/DCS/other ESC sequence) or
    //!   plain printable text: mixed text-plus-sequence and
    //!   unterminated strings refuse, so the policy gate
    //!   always knows what it is forwarding;
    //! - screen form requires the inner payload to start with
    //!   ESC, so a generic DCS (sixel, DECRQSS, …) is never
    //!   misclaimed as passthrough;
    //! - nesting (tmux inside tmux) is unwrapped at most
    //!   [`MAX_NESTING`] deep, charged before each level.
    use super::{dcs_payload, no_stray_controls};

    /// Largest accepted passthrough string, framing included.
    pub const MAX_PASSTHROUGH_BYTES: usize = 8 * 1024;
    /// Largest inner payload, after un-doubling.
    pub const MAX_INNER_BYTES: usize = 4 * 1024;
    /// Deepest tmux/screen nesting [`unwrap_nested`] follows.
    pub const MAX_NESTING: usize = 3;

    /// Which multiplexer's wrapping was used.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum MuxKind {
        Tmux,
        Screen,
    }

    impl MuxKind {
        pub fn name(self) -> &'static str {
            match self {
                MuxKind::Tmux => "tmux",
                MuxKind::Screen => "screen",
            }
        }
    }

    /// Shape of the inner payload: exactly one sequence, or
    /// plain text. Anything else does not parse.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum InnerKind {
        Osc,
        Csi,
        Apc,
        Dcs,
        EscSequence,
        PlainText,
    }

    impl InnerKind {
        pub fn name(self) -> &'static str {
            match self {
                InnerKind::Osc => "osc",
                InnerKind::Csi => "csi",
                InnerKind::Apc => "apc",
                InnerKind::Dcs => "dcs",
                InnerKind::EscSequence => "esc",
                InnerKind::PlainText => "text",
            }
        }
    }

    /// Host-state risk of an inner sequence, for policy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Risk {
        /// Display-only (colours, cursor, SGR-like).
        Low,
        /// Reads or writes the host clipboard (OSC 52).
        Clipboard,
        /// Title, notification, progress, hyperlinks, cwd:
        /// host UI state a log file should not silently set.
        HostUi,
        /// A string type we do not classify further
        /// (APC/DCS payloads, unknown OSC numbers).
        Opaque,
    }

    /// One unwrapped passthrough string. Fields are public,
    /// so consumers re-validate with [`Passthrough::validate`]
    /// (the policy gate does).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Passthrough {
        pub kind: MuxKind,
        pub inner: Vec<u8>,
        pub inner_kind: InnerKind,
    }

    impl Passthrough {
        pub fn validate(&self) -> bool {
            self.inner.len() <= MAX_INNER_BYTES
                && classify_inner(&self.inner) == Some(self.inner_kind)
                && (self.kind != MuxKind::Screen || self.inner.first() == Some(&0x1b))
        }
        pub fn risk(&self) -> Risk {
            inner_risk(&self.inner)
        }
    }

    /// Classify and validate an inner payload: exactly one
    /// sequence or plain printable text, capped, with no
    /// stray controls. Returns `None` for mixed, truncated
    /// or control-bearing payloads.
    pub fn classify_inner(inner: &[u8]) -> Option<InnerKind> {
        if inner.is_empty() || inner.len() > MAX_INNER_BYTES {
            return None;
        }
        if inner[0] != 0x1b {
            // Plain text: printable ASCII / UTF-8 bytes and
            // tab only — no ESC anywhere, no other controls.
            let ok = inner
                .iter()
                .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0xa0);
            return ok.then_some(InnerKind::PlainText);
        }
        // A BEL is only legal as an OSC terminator (final
        // byte) or inside a DCS body, where nested tmux
        // passthrough legitimately carries a BEL-terminated
        // OSC. Every other stray control refuses.
        let checked = if inner.last() == Some(&0x07) {
            &inner[..inner.len() - 1]
        } else {
            inner
        };
        let controls_ok = if inner.get(1) == Some(&b'P') {
            checked
                .iter()
                .all(|&b| b == 0x1b || b == 0x07 || (0x20..=0x7e).contains(&b) || b >= 0xa0)
        } else {
            no_stray_controls(checked)
        };
        if inner.len() < 2 || !controls_ok {
            return None;
        }
        match inner[1] {
            b']' => string_kind(inner, InnerKind::Osc, true),
            b'_' => string_kind(inner, InnerKind::Apc, false),
            b'P' => string_kind(inner, InnerKind::Dcs, false),
            b'[' => csi_kind(inner),
            // Two/three-byte ESC sequences: intermediates
            // 0x20..=0x2F then a final 0x30..=0x7E, and the
            // sequence must be the whole payload.
            0x20..=0x2f => {
                let mut i = 1;
                while i < inner.len() && (0x20..=0x2f).contains(&inner[i]) {
                    if i > 4 {
                        return None;
                    }
                    i += 1;
                }
                (i == inner.len() - 1 && (0x30..=0x7e).contains(&inner[i]))
                    .then_some(InnerKind::EscSequence)
            }
            0x30..=0x7e => (inner.len() == 2).then_some(InnerKind::EscSequence),
            _ => None,
        }
    }

    /// Validate a string sequence (`ESC ]/_/P … ST`, OSC also
    /// allows BEL): the terminator must be at the very end
    /// and no ESC may appear inside the body.
    fn string_kind(inner: &[u8], kind: InnerKind, allow_bel: bool) -> Option<InnerKind> {
        let body_end = if inner.len() >= 4
            && inner[inner.len() - 2] == 0x1b
            && inner[inner.len() - 1] == b'\\'
        {
            inner.len() - 2
        } else if allow_bel && inner.len() >= 3 && inner[inner.len() - 1] == 0x07 {
            inner.len() - 1
        } else {
            return None;
        };
        let body = &inner[2..body_end];
        if kind != InnerKind::Dcs && body.contains(&0x07) {
            return None;
        }
        if kind == InnerKind::Dcs {
            // A DCS body may contain ESC only doubled — that
            // is exactly the tmux-passthrough nesting form.
            // A lone ESC would be an early ST.
            let mut i = 0usize;
            while i < body.len() {
                if body[i] == 0x1b {
                    if body.get(i + 1) != Some(&0x1b) {
                        return None;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if body.contains(&0x1b) {
            return None;
        }
        Some(kind)
    }

    /// Validate a CSI sequence: parameter bytes
    /// 0x30..=0x3F, intermediates 0x20..=0x2F, one final
    /// 0x40..=0x7E at the very end.
    fn csi_kind(inner: &[u8]) -> Option<InnerKind> {
        if inner.len() < 3 {
            return None;
        }
        let final_byte = inner[inner.len() - 1];
        if !(0x40..=0x7e).contains(&final_byte) {
            return None;
        }
        let mut i = 2;
        while i < inner.len() - 1 && (0x30..=0x3f).contains(&inner[i]) {
            i += 1;
        }
        while i < inner.len() - 1 && (0x20..=0x2f).contains(&inner[i]) {
            i += 1;
        }
        (i == inner.len() - 1).then_some(InnerKind::Csi)
    }

    /// Risk tag for a validated inner payload, read from
    /// the shared VT classification (`crate::vt`) so the
    /// passthrough gate cannot disagree with the replay
    /// sanitiser about what a sequence does. (Proof round
    /// 4: this used to be a local table in which *every*
    /// CSI was Low — window ops, queries, DEC macro
    /// invocation and printer control forwarded by
    /// default — OSC 1337 copy capture was merely HostUi,
    /// OSC 5522 merely Opaque, colour queries Low, and a
    /// six-digit cap reclassified padded clipboard
    /// commands.) An unparseable or unknown payload is
    /// [`Risk::Opaque`], never low.
    pub fn inner_risk(inner: &[u8]) -> Risk {
        if classify_inner(inner).is_none() {
            return Risk::Opaque;
        }
        let report = crate::vt::scan(inner);
        if report.sequences.len() != 1 || report.truncated_input {
            return Risk::Opaque;
        }
        let seq = &report.sequences[0];
        if seq.truncated {
            return Risk::Opaque;
        }
        use crate::vt::SequenceKind as K;
        match seq.kind {
            K::Clipboard => Risk::Clipboard,
            K::Text | K::Control | K::Sgr | K::Cursor | K::Edit | K::Color | K::Charset => {
                Risk::Low
            }
            // EscapeOther is not display-only by default:
            // DECSTR soft reset (CSI ! p) and DECALN
            // (ESC # 8) live here. Only known-benign
            // two-byte escapes forward (proof 12).
            K::EscapeOther => {
                if inner.len() == 2
                    && inner[0] == 0x1b
                    && matches!(
                        inner[1],
                        b'7' | b'8' | b'=' | b'>' | b'D' | b'E' | b'M' | b'H'
                    )
                {
                    Risk::Low
                } else {
                    Risk::Opaque
                }
            }
            K::Title
            | K::Hyperlink
            | K::WorkingDirectory
            | K::ShellIntegration
            | K::Notification
            | K::Mode => Risk::HostUi,
            K::Query
            | K::Window
            | K::HostCommand
            | K::OscOther
            | K::Dcs
            | K::Apc
            | K::StringOther
            | K::InvalidBytes
            | K::Malformed => Risk::Opaque,
        }
    }

    /// Parse exactly one passthrough string. The byte cap is
    /// charged on the framed input before the inner payload
    /// is allocated, and the inner cap is charged as
    /// un-doubling proceeds, so a doubled-ESC bomb cannot
    /// allocate past [`MAX_INNER_BYTES`].
    pub fn parse(bytes: &[u8]) -> Option<Passthrough> {
        let payload = dcs_payload(bytes, MAX_PASSTHROUGH_BYTES)?;
        if let Some(rest) = payload.strip_prefix(b"tmux;") {
            let mut inner: Vec<u8> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                if rest[i] == 0x1b {
                    // Only a doubled ESC is legal here; the
                    // final ST was already stripped, so a lone
                    // ESC would be a desynchronisation.
                    if rest.get(i + 1) != Some(&0x1b) {
                        return None;
                    }
                    if inner.len() >= MAX_INNER_BYTES {
                        return None;
                    }
                    inner.push(0x1b);
                    i += 2;
                } else {
                    if inner.len() >= MAX_INNER_BYTES {
                        return None;
                    }
                    inner.push(rest[i]);
                    i += 1;
                }
            }
            let inner_kind = classify_inner(&inner)?;
            Some(Passthrough {
                kind: MuxKind::Tmux,
                inner,
                inner_kind,
            })
        } else {
            // Screen form: inner starts with ESC (so generic
            // DCS is not misclaimed) and contains no ST of its
            // own before the framing terminator.
            if payload.first() != Some(&0x1b) || payload.len() > MAX_INNER_BYTES {
                return None;
            }
            let inner_kind = classify_inner(payload)?;
            Some(Passthrough {
                kind: MuxKind::Screen,
                inner: payload.to_vec(),
                inner_kind,
            })
        }
    }

    /// Wrap an inner payload for `kind`. The inner payload is
    /// validated first, so the output can never contain an
    /// undoubled ESC (tmux) or a premature ST (screen)
    /// smuggled through an untrusted field. Output length is
    /// charged with checked arithmetic before allocation.
    pub fn encode(kind: MuxKind, inner: &[u8]) -> Option<Vec<u8>> {
        let inner_kind = classify_inner(inner)?;
        if kind == MuxKind::Screen && inner.first() != Some(&0x1b) {
            return None;
        }
        let _ = inner_kind;
        let escapes = inner.iter().filter(|&&b| b == 0x1b).count();
        let body_len = match kind {
            MuxKind::Tmux => inner.len().checked_add(escapes)?.checked_add(5)?,
            MuxKind::Screen => inner.len(),
        };
        let total = body_len.checked_add(4)?;
        if total > MAX_PASSTHROUGH_BYTES {
            return None;
        }
        let mut out: Vec<u8> = Vec::with_capacity(total);
        out.extend_from_slice(b"\x1bP");
        if kind == MuxKind::Tmux {
            out.extend_from_slice(b"tmux;");
            for &b in inner {
                if b == 0x1b {
                    out.push(0x1b);
                }
                out.push(b);
            }
        } else {
            out.extend_from_slice(inner);
        }
        out.extend_from_slice(b"\x1b\\");
        Some(out)
    }

    /// Result of unwrapping nested passthrough layers.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Nested {
        /// Wrappers seen, outermost first.
        pub kinds: Vec<MuxKind>,
        pub inner: Vec<u8>,
        pub inner_kind: InnerKind,
    }

    impl Nested {
        pub fn depth(&self) -> usize {
            self.kinds.len()
        }
        pub fn risk(&self) -> Risk {
            inner_risk(&self.inner)
        }
    }

    /// Unwrap up to `max_depth` (clamped to [`MAX_NESTING`])
    /// passthrough layers. Each level is charged against the
    /// depth cap before it is parsed; a payload still wrapped
    /// at the cap is refused rather than forwarded half-open.
    pub fn unwrap_nested(bytes: &[u8], max_depth: usize) -> Option<Nested> {
        let cap = max_depth.min(MAX_NESTING);
        if cap == 0 {
            return None;
        }
        let mut kinds: Vec<MuxKind> = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        let mut first = true;
        loop {
            let parsed = if first {
                first = false;
                parse(bytes)?
            } else {
                parse(&current)?
            };
            kinds.push(parsed.kind);
            if kinds.len() > cap {
                return None;
            }
            // Still wrapped? The inner payload of a DCS-kind
            // inner sequence may itself be a passthrough.
            if parsed.inner_kind == InnerKind::Dcs && parse(&parsed.inner).is_some() {
                if kinds.len() >= cap {
                    return None;
                }
                current = parsed.inner;
                continue;
            }
            return Some(Nested {
                kinds,
                inner: parsed.inner,
                inner_kind: parsed.inner_kind,
            });
        }
    }

    /// Forwarding policy. Defaults are conservative: tmux
    /// wrapping is honoured, screen wrapping is not (its
    /// plain-DCS form is too easy to confuse), clipboard and
    /// opaque payloads are denied, host-UI payloads are
    /// denied, and plain text is denied (passthrough exists
    /// for sequences, not for printing).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Policy {
        pub allow_tmux: bool,
        pub allow_screen: bool,
        pub allow_clipboard: bool,
        pub allow_host_ui: bool,
        pub allow_opaque: bool,
        pub allow_plain_text: bool,
        pub max_inner: usize,
    }

    impl Default for Policy {
        fn default() -> Policy {
            Policy {
                allow_tmux: true,
                allow_screen: false,
                allow_clipboard: false,
                allow_host_ui: false,
                allow_opaque: false,
                allow_plain_text: false,
                max_inner: MAX_INNER_BYTES,
            }
        }
    }

    /// Why a passthrough was denied.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Deny {
        Malformed,
        MuxNotAllowed,
        TooLarge,
        Clipboard,
        HostUi,
        Opaque,
        PlainText,
    }

    impl Deny {
        pub fn name(self) -> &'static str {
            match self {
                Deny::Malformed => "malformed",
                Deny::MuxNotAllowed => "mux-not-allowed",
                Deny::TooLarge => "too-large",
                Deny::Clipboard => "clipboard",
                Deny::HostUi => "host-ui",
                Deny::Opaque => "opaque",
                Deny::PlainText => "plain-text",
            }
        }
    }

    /// Policy verdict for one passthrough string.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Decision {
        Forward(Passthrough),
        Deny(Deny),
    }

    /// Parse and judge one passthrough string under `policy`.
    /// A forged `max_inner` above the hard cap is clamped to
    /// the hard cap, never honoured past it.
    pub fn evaluate(bytes: &[u8], policy: &Policy) -> Decision {
        let parsed = match parse(bytes) {
            Some(p) if p.validate() => p,
            _ => return Decision::Deny(Deny::Malformed),
        };
        let mux_ok = match parsed.kind {
            MuxKind::Tmux => policy.allow_tmux,
            MuxKind::Screen => policy.allow_screen,
        };
        if !mux_ok {
            return Decision::Deny(Deny::MuxNotAllowed);
        }
        if parsed.inner.len() > policy.max_inner.min(MAX_INNER_BYTES) {
            return Decision::Deny(Deny::TooLarge);
        }
        if parsed.inner_kind == InnerKind::PlainText && !policy.allow_plain_text {
            return Decision::Deny(Deny::PlainText);
        }
        match parsed.risk() {
            Risk::Low => Decision::Forward(parsed),
            Risk::Clipboard if policy.allow_clipboard => Decision::Forward(parsed),
            Risk::Clipboard => Decision::Deny(Deny::Clipboard),
            Risk::HostUi if policy.allow_host_ui => Decision::Forward(parsed),
            Risk::HostUi => Decision::Deny(Deny::HostUi),
            Risk::Opaque if policy.allow_opaque => Decision::Forward(parsed),
            Risk::Opaque => Decision::Deny(Deny::Opaque),
        }
    }

    /// Bounded tally of policy verdicts. Counts only; inner
    /// payloads are never retained.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Tally {
        pub forwarded: u64,
        pub denied: u64,
        pub clipboard_denied: u64,
        pub malformed: u64,
    }

    impl Tally {
        pub fn record(&mut self, decision: &Decision) {
            match decision {
                Decision::Forward(_) => {
                    self.forwarded = self.forwarded.saturating_add(1);
                }
                Decision::Deny(reason) => {
                    self.denied = self.denied.saturating_add(1);
                    match reason {
                        Deny::Clipboard => {
                            self.clipboard_denied = self.clipboard_denied.saturating_add(1);
                        }
                        Deny::Malformed => {
                            self.malformed = self.malformed.saturating_add(1);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// Counts/shape only; payloads never appear.
    pub fn summary(tally: &Tally) -> String {
        format!(
            "mux_passthrough forwarded={} denied={} clipboard_denied={} malformed={}",
            tally.forwarded, tally.denied, tally.clipboard_denied, tally.malformed
        )
    }
}

pub mod termcap {
    //! Legacy termcap entry parsing and `tc=` resolution.
    //!
    //! A termcap entry is one logical line (backslash-newline
    //! continuations joined):
    //! `name|alias|description:am:co#80:li#24:cl=\E[H\E[J:tc=xterm:`
    //! Capabilities are boolean (`am`), numeric (`co#80`),
    //! string (`cl=…`) or cancelled (`am@`, which also blocks
    //! inheritance through `tc=`). String values use the
    //! termcap escape language: `\E` ESC, `\n \r \t \b \f`,
    //! `\s` space, `\\`, `\:` and `\,` for the separators,
    //! `\ooo` octal, and `^X` control notation (`^[` ESC,
    //! `^?` DEL).
    //!
    //! `terminfo.rs` models the modern database; termcap is
    //! still what old programs, `TERMCAP` environment values
    //! and embedded systems hand a terminal, and its string
    //! capabilities are raw escape sequences — exactly the
    //! kind of untrusted field that must be decoded under
    //! caps and re-escaped before it is displayed or logged
    //! ([`sanitize_for_display`]).
    //!
    //! Strictness: entry, capability-count, name and string
    //! caps are charged before allocation; unknown escapes,
    //! raw controls, duplicate capability names within one
    //! entry, and out-of-range numerics refuse the whole
    //! entry rather than being repaired into a different
    //! terminal description.

    /// Largest accepted entry text, continuations included.
    pub const MAX_ENTRY_BYTES: usize = 16 * 1024;
    /// Most capabilities in one entry.
    pub const MAX_CAPS: usize = 256;
    /// Most names/aliases (description included) in one entry.
    pub const MAX_NAMES: usize = 16;
    /// Longest single name/alias/description, in chars.
    pub const MAX_NAME_CHARS: usize = 64;
    /// Longest capability name, in chars (classic termcap
    /// names are two; a few extensions are longer).
    pub const MAX_CAP_NAME_CHARS: usize = 8;
    /// Largest decoded string capability, in bytes.
    pub const MAX_STRING_BYTES: usize = 1024;
    /// Largest numeric capability value.
    pub const MAX_NUMERIC: u32 = 1_000_000;
    /// Deepest `tc=` inclusion chain [`resolve`] follows.
    pub const MAX_TC_DEPTH: usize = 8;
    /// Most entries [`resolve`] will search.
    pub const MAX_ENTRIES: usize = 64;

    /// One capability value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CapKind {
        Boolean,
        Numeric(u32),
        /// Decoded bytes (escapes already expanded).
        Text(Vec<u8>),
        /// `cap@`: cancelled, and blocks `tc=` inheritance.
        Cancelled,
    }

    /// One named capability. Fields are public, so encoders
    /// re-validate with [`Cap::validate`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Cap {
        pub name: String,
        pub kind: CapKind,
    }

    impl Cap {
        pub fn validate(&self) -> bool {
            valid_cap_name(&self.name)
                && match &self.kind {
                    CapKind::Boolean | CapKind::Cancelled => true,
                    CapKind::Numeric(n) => *n <= MAX_NUMERIC,
                    CapKind::Text(bytes) => {
                        bytes.len() <= MAX_STRING_BYTES && bytes.iter().all(|&b| b != 0)
                    }
                }
        }
        pub fn is_tc(&self) -> bool {
            self.name == "tc"
        }
    }

    fn valid_cap_name(name: &str) -> bool {
        let len = name.chars().count();
        (2..=MAX_CAP_NAME_CHARS).contains(&len)
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    }

    fn valid_entry_name(name: &str, allow_spaces: bool) -> bool {
        let len = name.chars().count();
        if len == 0 || len > MAX_NAME_CHARS {
            return false;
        }
        name.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '+' | '.' | '/' | '(' | ')')
                || (allow_spaces && c == ' ')
        })
    }

    /// One parsed termcap entry.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Entry {
        /// Primary name first, then aliases, then (usually)
        /// a free-text description as the last element.
        pub names: Vec<String>,
        pub caps: Vec<Cap>,
    }

    impl Entry {
        pub fn primary_name(&self) -> Option<&str> {
            self.names.first().map(String::as_str)
        }
        pub fn matches(&self, name: &str) -> bool {
            // The last element is conventionally a description
            // containing spaces; it can never equal a lookup
            // name because lookups reject spaces, so matching
            // every element is safe.
            self.names.iter().any(|n| n == name)
        }
        pub fn get(&self, cap: &str) -> Option<&CapKind> {
            self.caps.iter().find(|c| c.name == cap).map(|c| &c.kind)
        }
        pub fn get_bool(&self, cap: &str) -> bool {
            matches!(self.get(cap), Some(CapKind::Boolean))
        }
        pub fn get_numeric(&self, cap: &str) -> Option<u32> {
            match self.get(cap) {
                Some(CapKind::Numeric(n)) => Some(*n),
                _ => None,
            }
        }
        pub fn get_text(&self, cap: &str) -> Option<&[u8]> {
            match self.get(cap) {
                Some(CapKind::Text(bytes)) => Some(bytes),
                _ => None,
            }
        }
        /// The `tc=` inclusion target, if this entry has one.
        pub fn tc_target(&self) -> Option<&str> {
            match self.get("tc") {
                Some(CapKind::Text(bytes)) => std::str::from_utf8(bytes).ok(),
                _ => None,
            }
        }
        pub fn validate(&self) -> bool {
            !self.names.is_empty()
                && self.names.len() <= MAX_NAMES
                && self.caps.len() <= MAX_CAPS
                && self
                    .names
                    .iter()
                    .enumerate()
                    .all(|(i, n)| valid_entry_name(n, i > 0))
                && self.caps.iter().all(Cap::validate)
                && self
                    .caps
                    .iter()
                    .enumerate()
                    .all(|(i, cap)| self.caps[..i].iter().all(|prev| prev.name != cap.name))
        }
    }

    /// Join backslash-newline continuations under the entry
    /// cap. A trailing backslash with nothing after it, or a
    /// raw control other than tab/newline, refuses.
    fn logical_line(text: &str) -> Option<String> {
        if text.len() > MAX_ENTRY_BYTES {
            return None;
        }
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&'\n') => {
                    chars.next();
                    // Continuation: skip leading whitespace on
                    // the next physical line, as tic/termcap do.
                    while matches!(chars.peek(), Some(' ') | Some('\t')) {
                        chars.next();
                    }
                }
                '\\' if chars.peek().is_none() => return None,
                '\n' | '\r' => {
                    // A bare newline ends the entry; anything
                    // non-whitespace after it is a second
                    // entry, which this parser does not accept
                    // silently.
                    if chars.any(|c| !c.is_whitespace()) {
                        return None;
                    }
                    break;
                }
                c if (c as u32) < 0x20 && c != '\t' => return None,
                c if (c as u32) == 0x7f => return None,
                c => {
                    if out.len() + c.len_utf8() > MAX_ENTRY_BYTES {
                        return None;
                    }
                    out.push(c);
                }
            }
        }
        Some(out)
    }

    /// Decode a termcap string-capability value. The decoded
    /// length is charged as bytes are produced, so an escape
    /// bomb cannot allocate past [`MAX_STRING_BYTES`].
    fn decode_text(raw: &str) -> Option<Vec<u8>> {
        let bytes = raw.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let push = |out: &mut Vec<u8>, b: u8| -> Option<()> {
            if out.len() >= MAX_STRING_BYTES || b == 0 {
                return None;
            }
            out.push(b);
            Some(())
        };
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let esc = *bytes.get(i + 1)?;
                    match esc {
                        b'E' => push(&mut out, 0x1b)?,
                        b'n' => push(&mut out, b'\n')?,
                        b'r' => push(&mut out, b'\r')?,
                        b't' => push(&mut out, b'\t')?,
                        b'b' => push(&mut out, 0x08)?,
                        b'f' => push(&mut out, 0x0c)?,
                        b's' => push(&mut out, b' ')?,
                        b'\\' => push(&mut out, b'\\')?,
                        b':' => push(&mut out, b':')?,
                        b',' => push(&mut out, b',')?,
                        b'^' => push(&mut out, b'^')?,
                        b'0'..=b'7' => {
                            // Up to three octal digits, checked.
                            let mut value: u32 = 0;
                            let mut digits = 0usize;
                            while digits < 3 {
                                match bytes.get(i + 1 + digits) {
                                    Some(d @ b'0'..=b'7') => {
                                        value = value
                                            .checked_mul(8)?
                                            .checked_add(u32::from(d - b'0'))?;
                                        digits += 1;
                                    }
                                    _ => break,
                                }
                            }
                            if value > 0xff {
                                return None;
                            }
                            push(&mut out, value as u8)?;
                            i += digits;
                        }
                        _ => return None,
                    }
                    i += 2;
                }
                b'^' => {
                    let esc = *bytes.get(i + 1)?;
                    let value = match esc {
                        b'?' => 0x7f,
                        // ^@..^_ and the lowercase-letter form
                        // (^d = ^D = EOT) both occur in entries.
                        0x40..=0x5f | b'a'..=b'z' => esc & 0x1f,
                        _ => return None,
                    };
                    push(&mut out, value)?;
                    i += 2;
                }
                // Raw separators would have split the entry;
                // a raw '=' after the first is data, ':' is
                // not (it was the field separator).
                b':' => return None,
                b if b < 0x20 || b == 0x7f => return None,
                b => {
                    push(&mut out, b)?;
                    i += 1;
                }
            }
        }
        Some(out)
    }

    /// Parse one termcap entry. Capability and name counts
    /// are charged as fields are scanned, before each push.
    pub fn parse_entry(text: &str) -> Option<Entry> {
        let line = logical_line(text)?;
        // Split on unescaped ':' only: `\:` inside a string
        // capability is data, not a field separator. The
        // field count is charged against the cap as fields
        // are produced, before each push.
        let mut split_fields: Vec<String> = Vec::new();
        let mut field = String::new();
        let mut chars = line.chars();
        loop {
            match chars.next() {
                None => {
                    split_fields.push(field);
                    break;
                }
                Some('\\') => {
                    field.push('\\');
                    match chars.next() {
                        Some(escaped) => field.push(escaped),
                        None => return None,
                    }
                }
                Some(':') => {
                    if split_fields.len() > MAX_CAPS {
                        return None;
                    }
                    split_fields.push(std::mem::take(&mut field));
                }
                Some(c) => field.push(c),
            }
            if field.len() > MAX_ENTRY_BYTES {
                return None;
            }
        }
        let mut fields = split_fields.iter();
        let name_field = fields.next()?;
        let mut names: Vec<String> = Vec::new();
        for (index, name) in name_field.split('|').enumerate() {
            if names.len() >= MAX_NAMES {
                return None;
            }
            let name = name.trim();
            if !valid_entry_name(name, index > 0) {
                return None;
            }
            names.push(name.to_string());
        }
        if names.is_empty() {
            return None;
        }
        let mut caps: Vec<Cap> = Vec::new();
        for field in fields {
            let field = field.trim();
            if field.is_empty() {
                continue;
            }
            if caps.len() >= MAX_CAPS {
                return None;
            }
            let cap = parse_cap(field)?;
            if caps.iter().any(|c: &Cap| c.name == cap.name) {
                return None;
            }
            caps.push(cap);
        }
        let entry = Entry { names, caps };
        entry.validate().then_some(entry)
    }

    fn parse_cap(field: &str) -> Option<Cap> {
        // Split name from the kind marker: '#', '=', '@' or
        // end-of-field (boolean).
        let marker = field
            .char_indices()
            .find(|(_, c)| matches!(c, '#' | '=' | '@'));
        let (name, kind) = match marker {
            None => (field, CapKind::Boolean),
            Some((at, '#')) => {
                let digits = &field[at + 1..];
                if digits.is_empty() || digits.len() > 7 {
                    return None;
                }
                let mut value: u32 = 0;
                for d in digits.bytes() {
                    if !d.is_ascii_digit() {
                        return None;
                    }
                    value = value.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
                    if value > MAX_NUMERIC {
                        return None;
                    }
                }
                (&field[..at], CapKind::Numeric(value))
            }
            Some((at, '=')) => {
                let decoded = decode_text(&field[at + 1..])?;
                (&field[..at], CapKind::Text(decoded))
            }
            Some((at, '@')) => {
                if at + 1 != field.len() {
                    return None;
                }
                (&field[..at], CapKind::Cancelled)
            }
            Some(_) => return None,
        };
        if !valid_cap_name(name) {
            return None;
        }
        // tc= must name another entry, not arbitrary bytes:
        // it is followed as a lookup key, so keep it a name.
        if name == "tc" {
            match &kind {
                CapKind::Text(bytes) => {
                    let target = std::str::from_utf8(bytes).ok()?;
                    if !valid_entry_name(target, false) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(Cap {
            name: name.to_string(),
            kind,
        })
    }

    /// A `tc=`-resolved entry: merged capabilities plus the
    /// inclusion chain that produced them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Resolved {
        pub names: Vec<String>,
        pub caps: Vec<Cap>,
        /// Entry primary names followed, most specific first.
        pub chain: Vec<String>,
    }

    impl Resolved {
        pub fn get(&self, cap: &str) -> Option<&CapKind> {
            self.caps.iter().find(|c| c.name == cap).map(|c| &c.kind)
        }
        pub fn get_bool(&self, cap: &str) -> bool {
            matches!(self.get(cap), Some(CapKind::Boolean))
        }
        pub fn get_numeric(&self, cap: &str) -> Option<u32> {
            match self.get(cap) {
                Some(CapKind::Numeric(n)) => Some(*n),
                _ => None,
            }
        }
        pub fn get_text(&self, cap: &str) -> Option<&[u8]> {
            match self.get(cap) {
                Some(CapKind::Text(bytes)) => Some(bytes),
                _ => None,
            }
        }
    }

    /// Resolve `name` against `entries`, following `tc=`
    /// inclusions. The most specific definition wins; a
    /// cancelled capability removes the name and blocks
    /// inheritance; `tc=` itself never appears in the result.
    /// Cycles and chains deeper than [`MAX_TC_DEPTH`] refuse
    /// (return `None`) rather than truncating silently, and
    /// every entry consulted is re-validated first, so a
    /// forged entry cannot smuggle oversized state in.
    pub fn resolve(entries: &[Entry], name: &str) -> Option<Resolved> {
        if entries.len() > MAX_ENTRIES || !valid_entry_name(name, false) {
            return None;
        }
        let mut caps: Vec<Cap> = Vec::new();
        let mut blocked: Vec<String> = Vec::new();
        let mut chain: Vec<String> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut current = name.to_string();
        loop {
            if chain.len() > MAX_TC_DEPTH {
                return None;
            }
            let entry = entries.iter().find(|e| e.matches(&current))?;
            if !entry.validate() {
                return None;
            }
            let primary = entry.primary_name()?.to_string();
            if chain.contains(&primary) {
                return None;
            }
            if chain.is_empty() {
                names = entry.names.clone();
            }
            chain.push(primary);
            for cap in &entry.caps {
                if cap.is_tc() {
                    continue;
                }
                if caps.iter().any(|c| c.name == cap.name) || blocked.iter().any(|b| b == &cap.name)
                {
                    continue;
                }
                match &cap.kind {
                    CapKind::Cancelled => {
                        if blocked.len() >= MAX_CAPS {
                            return None;
                        }
                        blocked.push(cap.name.clone());
                    }
                    _ => {
                        if caps.len() >= MAX_CAPS {
                            return None;
                        }
                        caps.push(cap.clone());
                    }
                }
            }
            match entry.tc_target() {
                Some(target) => {
                    if chain.len() > MAX_TC_DEPTH {
                        return None;
                    }
                    current = target.to_string();
                }
                None => break,
            }
        }
        Some(Resolved { names, caps, chain })
    }

    /// Escape decoded capability bytes for display/logging:
    /// every control becomes `\E`/`^X`/`\ooo` notation, so
    /// the result is printable ASCII and cannot inject an
    /// escape sequence into whatever shows it. Output length
    /// is bounded by 4× the input cap, charged up front.
    pub fn sanitize_for_display(bytes: &[u8]) -> Option<String> {
        if bytes.len() > MAX_STRING_BYTES {
            return None;
        }
        let mut out = String::with_capacity(bytes.len().checked_mul(4)?);
        for &b in bytes {
            match b {
                0x1b => out.push_str("\\E"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                b' ' => out.push_str("\\s"),
                b'\\' => out.push_str("\\\\"),
                b':' => out.push_str("\\:"),
                b',' => out.push_str("\\,"),
                b'^' => out.push_str("\\^"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\{b:03o}")),
            }
        }
        Some(out)
    }

    /// Canonical re-encode of an entry. The entry is
    /// re-validated first; string capabilities are escaped
    /// with [`sanitize_for_display`], so the output is a
    /// single printable line that parses back to the same
    /// entry and cannot carry raw controls.
    pub fn encode_entry(entry: &Entry) -> Option<String> {
        if !entry.validate() {
            return None;
        }
        let mut out = entry.names.join("|");
        for cap in &entry.caps {
            out.push(':');
            out.push_str(&cap.name);
            match &cap.kind {
                CapKind::Boolean => {}
                CapKind::Cancelled => out.push('@'),
                CapKind::Numeric(n) => out.push_str(&format!("#{n}")),
                CapKind::Text(bytes) => {
                    out.push('=');
                    out.push_str(&sanitize_for_display(bytes)?);
                }
            }
            if out.len() > MAX_ENTRY_BYTES {
                return None;
            }
        }
        out.push(':');
        Some(out)
    }

    /// Counts/shape only; names and capability strings never
    /// appear.
    pub fn summary(entry: &Entry) -> String {
        let (mut bools, mut nums, mut texts, mut cancelled) = (0u64, 0u64, 0u64, 0u64);
        for cap in entry.caps.iter().take(MAX_CAPS) {
            match cap.kind {
                CapKind::Boolean => bools = bools.saturating_add(1),
                CapKind::Numeric(_) => nums = nums.saturating_add(1),
                CapKind::Text(_) => texts = texts.saturating_add(1),
                CapKind::Cancelled => cancelled = cancelled.saturating_add(1),
            }
        }
        format!(
            "termcap names={} caps={} bool={} numeric={} text={} cancelled={} tc={}",
            entry.names.len().min(MAX_NAMES),
            entry.caps.len().min(MAX_CAPS),
            bools,
            nums,
            texts,
            cancelled,
            entry.tc_target().is_some()
        )
    }
}

pub mod dec_tparm {
    //! DECREQTPARM: request terminal parameters (`CSI Ps x`).
    //!
    //! The VT100-era query a host uses to learn the line
    //! discipline the terminal believes it is on. `Ps = 0`
    //! asks for a report; `Ps = 1` asks for a report *and*
    //! for unsolicited reports whenever the parameters
    //! change. The reply is seven fields:
    //! `CSI sol ; par ; nbits ; xspeed ; rspeed ; clkmul ;
    //! flags x` where `sol` is 2 (solicited) or 3
    //! (unsolicited), `par` the parity code, `nbits` 7 or 8,
    //! the speeds are DEC speed codes (not baud rates — see
    //! [`baud_tenths_for_code`]), `clkmul` the clock
    //! multiplier and `flags` a small bitmask (modelled here
    //! as: bit 0 = STP option present, bit 1 = auto-answerback
    //! armed; unknown bits refuse the report).
    //!
    //! Nothing in the crate modelled this: `capabilities.rs`
    //! parses DA/DECRQM replies and `leap16::query_caps`
    //! answers DA/DSR/XTGETTCAP, but the `CSI … x` family
    //! was unclaimed. The model is pure: parse a request,
    //! build/parse a report, map speed codes both ways.
    use super::{param_or, parse_csi_intermediate};

    /// Largest accepted request/report, in bytes.
    pub const MAX_REPORT_BYTES: usize = 64;
    /// Highest DEC speed code modelled (15 = 19200 baud).
    pub const MAX_SPEED_CODE: u8 = 15;
    /// Highest clock multiplier accepted.
    pub const MAX_CLOCK_MULTIPLIER: u32 = 255;
    /// Known flag bits; anything else refuses the report.
    pub const KNOWN_FLAGS: u32 = 0b11;

    /// Parity code from the report's `par` field.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Parity {
        None,
        Odd,
        Even,
        Mark,
        Space,
    }

    impl Parity {
        pub fn code(self) -> u32 {
            match self {
                Parity::None => 1,
                Parity::Odd => 2,
                Parity::Even => 3,
                Parity::Mark => 4,
                Parity::Space => 5,
            }
        }
        pub fn from_code(code: u32) -> Option<Parity> {
            match code {
                1 => Some(Parity::None),
                2 => Some(Parity::Odd),
                3 => Some(Parity::Even),
                4 => Some(Parity::Mark),
                5 => Some(Parity::Space),
                _ => None,
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                Parity::None => "none",
                Parity::Odd => "odd",
                Parity::Even => "even",
                Parity::Mark => "mark",
                Parity::Space => "space",
            }
        }
    }

    /// DEC speed-code table, baud × 10 (code 3 is 134.5).
    const SPEED_BAUD_TENTHS: [u32; 16] = [
        500, 750, 1100, 1345, 1500, 2000, 3000, 6000, 12000, 18000, 20000, 24000, 36000, 48000,
        96000, 192000,
    ];

    /// Baud rate (×10) for a DEC speed code.
    pub fn baud_tenths_for_code(code: u8) -> Option<u32> {
        SPEED_BAUD_TENTHS.get(usize::from(code)).copied()
    }

    /// DEC speed code for an exact baud rate (×10). Rates
    /// between table entries have no code and return `None`
    /// rather than being rounded into a different line speed.
    pub fn code_for_baud_tenths(baud_tenths: u32) -> Option<u8> {
        SPEED_BAUD_TENTHS
            .iter()
            .position(|&b| b == baud_tenths)
            .and_then(|i| u8::try_from(i).ok())
    }

    /// A parsed DECREQTPARM request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Request {
        /// `Ps = 1`: also report unsolicited on change.
        pub unsolicited_on_change: bool,
    }

    /// Parse `CSI Ps x` with `Ps` 0, 1 or omitted (= 0).
    /// Any other parameter count/value refuses.
    pub fn parse_request(bytes: &[u8]) -> Option<Request> {
        if bytes.len() > MAX_REPORT_BYTES {
            return None;
        }
        let params = parse_csi_intermediate(bytes, None, b'x', 1, 1)?;
        match param_or(&params, 0, 0) {
            0 => Some(Request {
                unsolicited_on_change: false,
            }),
            1 => Some(Request {
                unsolicited_on_change: true,
            }),
            _ => None,
        }
    }

    /// Encode a DECREQTPARM request.
    pub fn encode_request(request: Request) -> Vec<u8> {
        if request.unsolicited_on_change {
            b"\x1b[1x".to_vec()
        } else {
            b"\x1b[0x".to_vec()
        }
    }

    /// The seven-field terminal-parameters report. Fields
    /// are public, so encoders re-validate with
    /// [`Report::validate`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Report {
        /// True for an unsolicited report (`sol = 3`),
        /// false for a solicited one (`sol = 2`).
        pub unsolicited: bool,
        pub parity: Parity,
        /// Data bits per character: 7 or 8.
        pub bits: u8,
        /// DEC speed codes, `0..=MAX_SPEED_CODE`.
        pub transmit_code: u8,
        pub receive_code: u8,
        pub clock_multiplier: u32,
        pub flags: u32,
    }

    impl Default for Report {
        /// A modern default: no parity, 8 bits, 9600 baud
        /// both ways (code 14), multiplier 1, no flags.
        fn default() -> Report {
            Report {
                unsolicited: false,
                parity: Parity::None,
                bits: 8,
                transmit_code: 14,
                receive_code: 14,
                clock_multiplier: 1,
                flags: 0,
            }
        }
    }

    impl Report {
        pub fn validate(&self) -> bool {
            matches!(self.bits, 7 | 8)
                && self.transmit_code <= MAX_SPEED_CODE
                && self.receive_code <= MAX_SPEED_CODE
                && self.clock_multiplier <= MAX_CLOCK_MULTIPLIER
                && self.flags & !KNOWN_FLAGS == 0
        }
        pub fn transmit_baud_tenths(&self) -> Option<u32> {
            baud_tenths_for_code(self.transmit_code)
        }
        pub fn receive_baud_tenths(&self) -> Option<u32> {
            baud_tenths_for_code(self.receive_code)
        }
        /// True when transmit and receive speeds differ
        /// (split-speed line), which some hosts mishandle.
        pub fn is_split_speed(&self) -> bool {
            self.transmit_code != self.receive_code
        }
    }

    /// Parse a seven-field report. Every field is
    /// range-checked; a short, long or out-of-range report
    /// refuses whole rather than defaulting fields.
    pub fn parse_report(bytes: &[u8]) -> Option<Report> {
        if bytes.len() > MAX_REPORT_BYTES {
            return None;
        }
        let params = parse_csi_intermediate(bytes, None, b'x', 7, 100_000)?;
        if params.len() != 7 || params.iter().any(Option::is_none) {
            return None;
        }
        let field = |i: usize| param_or(&params, i, 0);
        let report = Report {
            unsolicited: match field(0) {
                2 => false,
                3 => true,
                _ => return None,
            },
            parity: Parity::from_code(field(1))?,
            bits: u8::try_from(field(2)).ok()?,
            transmit_code: u8::try_from(field(3)).ok()?,
            receive_code: u8::try_from(field(4)).ok()?,
            clock_multiplier: field(5),
            flags: field(6),
        };
        report.validate().then_some(report)
    }

    /// Encode a report, re-validating first so a forged
    /// struct cannot emit out-of-range fields.
    pub fn encode_report(report: &Report) -> Option<Vec<u8>> {
        if !report.validate() {
            return None;
        }
        let sol = if report.unsolicited { 3 } else { 2 };
        Some(
            format!(
                "\x1b[{};{};{};{};{};{};{}x",
                sol,
                report.parity.code(),
                report.bits,
                report.transmit_code,
                report.receive_code,
                report.clock_multiplier,
                report.flags
            )
            .into_bytes(),
        )
    }

    /// Answering state: current parameters plus whether the
    /// host asked for unsolicited reports on change.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct State {
        pub report: Report,
        pub unsolicited_on_change: bool,
        pub requests: u64,
        pub refused: u64,
    }

    impl Default for State {
        fn default() -> State {
            State {
                report: Report::default(),
                unsolicited_on_change: false,
                requests: 0,
                refused: 0,
            }
        }
    }

    impl State {
        /// Answer one request byte string. Returns the reply
        /// bytes, or `None` (counted as refused) for anything
        /// that is not a well-formed DECREQTPARM — including
        /// a report, which must never be answered as if it
        /// were a request (that way lies a reply loop).
        pub fn answer(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
            if parse_report(bytes).is_some() {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            match parse_request(bytes) {
                Some(request) => {
                    self.requests = self.requests.saturating_add(1);
                    self.unsolicited_on_change = request.unsolicited_on_change;
                    let mut reply = self.report;
                    reply.unsolicited = false;
                    encode_report(&reply)
                }
                None => {
                    self.refused = self.refused.saturating_add(1);
                    None
                }
            }
        }

        /// Note a parameter change. Returns an unsolicited
        /// report to send when the host asked for them, else
        /// `None`. A forged new report is refused and the old
        /// parameters are kept.
        pub fn update(&mut self, new_report: Report) -> Option<Vec<u8>> {
            if !new_report.validate() {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            self.report = new_report;
            if self.unsolicited_on_change {
                let mut reply = new_report;
                reply.unsolicited = true;
                encode_report(&reply)
            } else {
                None
            }
        }
    }

    /// Counts/shape only.
    pub fn summary(state: &State) -> String {
        format!(
            "dec_tparm requests={} refused={} unsolicited_on_change={} bits={} tx_code={} rx_code={} split={}",
            state.requests,
            state.refused,
            state.unsolicited_on_change,
            state.report.bits,
            state.report.transmit_code,
            state.report.receive_code,
            state.report.is_split_speed()
        )
    }
}

pub mod dec_tst {
    //! DECTST confidence tests (`CSI 2 ; Ps y`) as a gated plan.
    //!
    //! A DEC terminal can be told by program output to run
    //! power-up self-tests, data loopback, EIA modem-control
    //! and printer-port tests. On real hardware these are
    //! disruptive — loopback tests take the line over — so a
    //! modern terminal must treat the sequence as a *request
    //! to plan*, never as an instruction to execute silently.
    //! This module parses the request (modelled subset: the
    //! first parameter is 2, the second is a bitmask of the
    //! tests below), builds a plan naming what would run,
    //! and judges it against a policy, a confirmation flag
    //! and a deterministic rate limiter. It runs nothing.
    //!
    //! Time is injected (`now_ms`) rather than read from a
    //! clock, so behaviour is deterministic and testable;
    //! arithmetic on timestamps is saturating, so a wrapped
    //! or forged clock cannot make the limiter permissive.
    use super::{param_or, parse_csi_intermediate};

    /// Largest accepted request, in bytes.
    pub const MAX_REQUEST_BYTES: usize = 32;
    /// Bitmask of every test this model knows.
    pub const KNOWN_TESTS: u32 = 0b1_1111;
    /// Most test runs the limiter remembers.
    pub const MAX_REMEMBERED_RUNS: usize = 16;

    /// One confidence test (bit in the `Ps` mask).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Test {
        PowerUp,
        DataLoopback,
        ModemControl,
        PrinterPort,
        Keyboard,
    }

    impl Test {
        pub fn bit(self) -> u32 {
            match self {
                Test::PowerUp => 1,
                Test::DataLoopback => 2,
                Test::ModemControl => 4,
                Test::PrinterPort => 8,
                Test::Keyboard => 16,
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                Test::PowerUp => "power-up",
                Test::DataLoopback => "data-loopback",
                Test::ModemControl => "modem-control",
                Test::PrinterPort => "printer-port",
                Test::Keyboard => "keyboard",
            }
        }
        /// Tests that take over a line/port and therefore
        /// always need explicit confirmation.
        pub fn is_disruptive(self) -> bool {
            matches!(
                self,
                Test::DataLoopback | Test::ModemControl | Test::PrinterPort
            )
        }
        pub fn all() -> [Test; 5] {
            [
                Test::PowerUp,
                Test::DataLoopback,
                Test::ModemControl,
                Test::PrinterPort,
                Test::Keyboard,
            ]
        }
    }

    /// Tests named by a mask, in bit order. Unknown bits are
    /// ignored here; [`parse_request`] refuses them on the
    /// wire so a plan never silently drops a requested test.
    pub fn tests_in_mask(mask: u32) -> Vec<Test> {
        Test::all()
            .into_iter()
            .filter(|t| mask & t.bit() != 0)
            .collect()
    }

    /// Parse `CSI 2 ; Ps y`. The first parameter must be
    /// exactly 2, the mask must be non-zero and name only
    /// known tests.
    pub fn parse_request(bytes: &[u8]) -> Option<u32> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let params = parse_csi_intermediate(bytes, None, b'y', 2, KNOWN_TESTS)?;
        if params.len() != 2 || param_or(&params, 0, 0) != 2 {
            return None;
        }
        let mask = params[1]?;
        if mask == 0 || mask & !KNOWN_TESTS != 0 {
            return None;
        }
        Some(mask)
    }

    /// Encode a DECTST request for a known, non-zero mask.
    pub fn encode_request(mask: u32) -> Option<Vec<u8>> {
        if mask == 0 || mask & !KNOWN_TESTS != 0 {
            return None;
        }
        Some(format!("\x1b[2;{mask}y").into_bytes())
    }

    /// What running a request would do.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Plan {
        pub mask: u32,
        pub tests: Vec<Test>,
        pub disruptive: bool,
        pub requires_confirmation: bool,
    }

    impl Plan {
        pub fn from_mask(mask: u32) -> Option<Plan> {
            if mask == 0 || mask & !KNOWN_TESTS != 0 {
                return None;
            }
            let tests = tests_in_mask(mask);
            let disruptive = tests.iter().any(|t| t.is_disruptive());
            Some(Plan {
                mask,
                requires_confirmation: disruptive,
                tests,
                disruptive,
            })
        }
        pub fn validate(&self) -> bool {
            Plan::from_mask(self.mask).is_some_and(|fresh| fresh == *self)
        }
    }

    /// Which tests may run at all. Defaults: only the
    /// power-up self-test is allowed; anything that touches
    /// a line or port is off until explicitly enabled.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Policy {
        pub allow_power_up: bool,
        pub allow_data_loopback: bool,
        pub allow_modem_control: bool,
        pub allow_printer_port: bool,
        pub allow_keyboard: bool,
    }

    impl Default for Policy {
        fn default() -> Policy {
            Policy {
                allow_power_up: true,
                allow_data_loopback: false,
                allow_modem_control: false,
                allow_printer_port: false,
                allow_keyboard: false,
            }
        }
    }

    impl Policy {
        pub fn allows(&self, test: Test) -> bool {
            match test {
                Test::PowerUp => self.allow_power_up,
                Test::DataLoopback => self.allow_data_loopback,
                Test::ModemControl => self.allow_modem_control,
                Test::PrinterPort => self.allow_printer_port,
                Test::Keyboard => self.allow_keyboard,
            }
        }
        /// First test in the plan this policy forbids, if any.
        pub fn first_forbidden(&self, plan: &Plan) -> Option<Test> {
            plan.tests.iter().copied().find(|t| !self.allows(*t))
        }
    }

    /// Deterministic rate limiter over injected time: at
    /// most `max_runs` runs in any `window_ms`, and at least
    /// `min_interval_ms` between runs. Remembered run times
    /// live in a fixed ring, so state is bounded by
    /// construction; forged limits are clamped to the ring.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RateLimiter {
        pub max_runs: usize,
        pub window_ms: u64,
        pub min_interval_ms: u64,
        runs: [u64; MAX_REMEMBERED_RUNS],
        recorded: usize,
        head: usize,
    }

    impl Default for RateLimiter {
        /// At most 3 runs per minute, 10 s apart.
        fn default() -> RateLimiter {
            RateLimiter::new(3, 60_000, 10_000)
        }
    }

    impl RateLimiter {
        pub fn new(max_runs: usize, window_ms: u64, min_interval_ms: u64) -> RateLimiter {
            RateLimiter {
                max_runs: max_runs.clamp(1, MAX_REMEMBERED_RUNS),
                window_ms,
                min_interval_ms,
                runs: [0; MAX_REMEMBERED_RUNS],
                recorded: 0,
                head: 0,
            }
        }
        fn remembered(&self) -> &[u64] {
            &self.runs[..self.recorded.min(MAX_REMEMBERED_RUNS)]
        }
        /// Would a run at `now_ms` be within the limits?
        /// Pure check; [`RateLimiter::record`] commits it.
        /// A `now_ms` earlier than a remembered run (clock
        /// went backwards) counts that run as still inside
        /// the window — saturating subtraction makes the
        /// limiter stricter, never looser.
        pub fn allows(&self, now_ms: u64) -> bool {
            let cap = self.max_runs.clamp(1, MAX_REMEMBERED_RUNS);
            let mut in_window = 0usize;
            for &run in self.remembered() {
                if now_ms.saturating_sub(run) < self.window_ms || run > now_ms {
                    in_window = in_window.saturating_add(1);
                }
                if run <= now_ms && now_ms.saturating_sub(run) < self.min_interval_ms {
                    return false;
                }
                if run > now_ms {
                    return false;
                }
            }
            in_window < cap
        }
        pub fn record(&mut self, now_ms: u64) {
            self.runs[self.head] = now_ms;
            self.head = (self.head + 1) % MAX_REMEMBERED_RUNS;
            self.recorded = (self.recorded + 1).min(MAX_REMEMBERED_RUNS);
        }
        pub fn recorded_runs(&self) -> usize {
            self.recorded.min(MAX_REMEMBERED_RUNS)
        }
    }

    /// Why a request was denied.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Deny {
        Malformed,
        Forbidden(Test),
        RateLimited,
    }

    impl Deny {
        pub fn name(self) -> &'static str {
            match self {
                Deny::Malformed => "malformed",
                Deny::Forbidden(_) => "forbidden",
                Deny::RateLimited => "rate-limited",
            }
        }
    }

    /// Policy verdict for one DECTST request.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Decision {
        /// May run now (the caller still decides whether to).
        Run(Plan),
        /// Allowed in principle, but a disruptive test needs
        /// the user's explicit confirmation first.
        NeedsConfirmation(Plan),
        Deny(Deny),
    }

    /// Judge one request. The limiter is only charged when
    /// the verdict is [`Decision::Run`], so denied or
    /// unconfirmed requests cannot exhaust the budget and
    /// lock out a later legitimate test.
    pub fn evaluate(
        bytes: &[u8],
        policy: &Policy,
        limiter: &mut RateLimiter,
        now_ms: u64,
        confirmed: bool,
    ) -> Decision {
        let plan = match parse_request(bytes).and_then(Plan::from_mask) {
            Some(plan) if plan.validate() => plan,
            _ => return Decision::Deny(Deny::Malformed),
        };
        if let Some(test) = policy.first_forbidden(&plan) {
            return Decision::Deny(Deny::Forbidden(test));
        }
        if plan.requires_confirmation && !confirmed {
            return Decision::NeedsConfirmation(plan);
        }
        if !limiter.allows(now_ms) {
            return Decision::Deny(Deny::RateLimited);
        }
        limiter.record(now_ms);
        Decision::Run(plan)
    }

    /// Bounded tally of verdicts. Counts only.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Tally {
        pub run: u64,
        pub needs_confirmation: u64,
        pub denied: u64,
        pub rate_limited: u64,
    }

    impl Tally {
        pub fn record(&mut self, decision: &Decision) {
            match decision {
                Decision::Run(_) => self.run = self.run.saturating_add(1),
                Decision::NeedsConfirmation(_) => {
                    self.needs_confirmation = self.needs_confirmation.saturating_add(1);
                }
                Decision::Deny(reason) => {
                    self.denied = self.denied.saturating_add(1);
                    if *reason == Deny::RateLimited {
                        self.rate_limited = self.rate_limited.saturating_add(1);
                    }
                }
            }
        }
    }

    /// Counts/shape only.
    pub fn summary(tally: &Tally, limiter: &RateLimiter) -> String {
        format!(
            "dec_tst run={} needs_confirmation={} denied={} rate_limited={} remembered_runs={}",
            tally.run,
            tally.needs_confirmation,
            tally.denied,
            tally.rate_limited,
            limiter.recorded_runs()
        )
    }
}

pub mod dec_upss {
    //! DECRQUPSS and the user-preferred supplemental set.
    //!
    //! Beyond the G0–G3 designations `charset.rs` models, a
    //! DEC terminal has a *user-preferred supplemental set*
    //! (UPSS): the 94- or 96-character set the user chose in
    //! setup, which programs can query with DECRQUPSS
    //! (`CSI & u`) and set with the DCS form
    //! `DCS Ps ! u Dscs ST`, where `Ps` is 0 for a
    //! 94-character set or 1 for a 96-character set and
    //! `Dscs` is the charset designator (intermediate bytes
    //! `0x20..=0x2F` plus a final byte `0x30..=0x7E`, e.g.
    //! `%5` for DEC Supplemental). The same DCS form is the
    //! report the terminal sends back.
    //!
    //! The designator is untrusted program output that later
    //! gets echoed in replies, so it is validated byte-class
    //! by byte-class and length-capped before it is stored;
    //! nothing outside printable ASCII can ever be reflected.
    //! Setting the UPSS is policy-gated: it is user
    //! preference state, and a program silently changing it
    //! changes how every later program's text renders.
    use super::{dcs_payload, parse_csi_intermediate};

    /// Largest accepted DCS report/set string, framing included.
    pub const MAX_DCS_BYTES: usize = 32;
    /// Longest charset designator, in bytes.
    pub const MAX_DESIGNATOR_BYTES: usize = 4;

    /// Whether the supplemental set has 94 or 96 characters.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum CharsetSize {
        Chars94,
        Chars96,
    }

    impl CharsetSize {
        pub fn code(self) -> u32 {
            match self {
                CharsetSize::Chars94 => 0,
                CharsetSize::Chars96 => 1,
            }
        }
        pub fn from_code(code: u32) -> Option<CharsetSize> {
            match code {
                0 => Some(CharsetSize::Chars94),
                1 => Some(CharsetSize::Chars96),
                _ => None,
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                CharsetSize::Chars94 => "94",
                CharsetSize::Chars96 => "96",
            }
        }
    }

    /// Validate a charset designator: 1..=4 bytes, all but
    /// the last intermediates (`0x20..=0x2F`), the last a
    /// final byte (`0x30..=0x7E`). A single final byte with
    /// no intermediate is legal (e.g. `B`).
    pub fn valid_designator(designator: &[u8]) -> bool {
        if designator.is_empty() || designator.len() > MAX_DESIGNATOR_BYTES {
            return false;
        }
        let (last, intermediates) = match designator.split_last() {
            Some(pair) => pair,
            None => return false,
        };
        (0x30..=0x7e).contains(last) && intermediates.iter().all(|b| (0x20..=0x2f).contains(b))
    }

    /// A user-preferred supplemental set value. Fields are
    /// public, so consumers re-validate with
    /// [`Upss::validate`] before storing or echoing it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Upss {
        pub size: CharsetSize,
        pub designator: Vec<u8>,
    }

    impl Upss {
        pub fn new(size: CharsetSize, designator: &[u8]) -> Option<Upss> {
            let upss = Upss {
                size,
                designator: designator.to_vec(),
            };
            upss.validate().then_some(upss)
        }
        pub fn validate(&self) -> bool {
            valid_designator(&self.designator)
        }
        /// The designator as text. Safe by construction: a
        /// validated designator is printable ASCII only, so
        /// this can never carry a control into output.
        pub fn designator_str(&self) -> Option<&str> {
            if !self.validate() {
                return None;
            }
            std::str::from_utf8(&self.designator).ok()
        }
        /// Friendly name for designators this model knows.
        /// Unknown designators return `None`, not a guess.
        pub fn known_name(&self) -> Option<&'static str> {
            match self.designator.as_slice() {
                b"%5" => Some("DEC Supplemental"),
                b"%6" => Some("DEC Portuguese Supplemental"),
                b"&4" => Some("DEC Hebrew Supplemental"),
                b"&5" => Some("DEC Greek Supplemental"),
                b"&6" => Some("DEC Turkish Supplemental"),
                _ => None,
            }
        }
    }

    impl Default for Upss {
        /// DEC Supplemental, 94-character: the common default.
        fn default() -> Upss {
            Upss {
                size: CharsetSize::Chars94,
                designator: b"%5".to_vec(),
            }
        }
    }

    /// True when `bytes` is exactly a DECRQUPSS request
    /// (`CSI & u`, no parameters).
    pub fn is_request(bytes: &[u8]) -> bool {
        match parse_csi_intermediate(bytes, Some(b'&'), b'u', 1, 0) {
            Some(params) => params.is_empty() || params == [None],
            None => false,
        }
    }

    /// Encode a DECRQUPSS request.
    pub fn encode_request() -> Vec<u8> {
        b"\x1b[&u".to_vec()
    }

    /// Parse the DCS report/set form `DCS Ps ! u Dscs ST`.
    /// The framing cap is charged before the designator is
    /// allocated, and the designator is validated before it
    /// is stored.
    pub fn parse_dcs(bytes: &[u8]) -> Option<Upss> {
        let payload = dcs_payload(bytes, MAX_DCS_BYTES)?;
        // Payload: Ps '!' 'u' Dscs, Ps a single digit 0/1.
        if payload.len() < 4 || payload[1] != b'!' || payload[2] != b'u' {
            return None;
        }
        let size = CharsetSize::from_code(u32::from(payload[0].checked_sub(b'0')?))?;
        Upss::new(size, &payload[3..])
    }

    /// Encode the DCS report/set form, re-validating first
    /// so a forged designator cannot inject bytes into the
    /// reply.
    pub fn encode_dcs(upss: &Upss) -> Option<Vec<u8>> {
        if !upss.validate() {
            return None;
        }
        let mut out: Vec<u8> = Vec::with_capacity(7 + upss.designator.len());
        out.extend_from_slice(b"\x1bP");
        out.push(b'0' + upss.size.code() as u8);
        out.extend_from_slice(b"!u");
        out.extend_from_slice(&upss.designator);
        out.extend_from_slice(b"\x1b\\");
        Some(out)
    }

    /// Whether programs may set the UPSS, or only query it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Policy {
        pub allow_set: bool,
        pub allow_query: bool,
    }

    impl Default for Policy {
        /// Query allowed, set denied: the UPSS is the user's
        /// preference, not the program's.
        fn default() -> Policy {
            Policy {
                allow_set: false,
                allow_query: true,
            }
        }
    }

    /// UPSS state with bounded counters.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct State {
        pub current: Upss,
        pub queries: u64,
        pub sets: u64,
        pub refused: u64,
    }

    impl Default for State {
        fn default() -> State {
            State {
                current: Upss::default(),
                queries: 0,
                sets: 0,
                refused: 0,
            }
        }
    }

    impl State {
        /// Answer a DECRQUPSS request with the current value,
        /// when policy allows queries. Anything else —
        /// including a DCS set string mistaken for a query —
        /// is refused and counted, never answered.
        pub fn answer_query(&mut self, bytes: &[u8], policy: &Policy) -> Option<Vec<u8>> {
            if !policy.allow_query || !is_request(bytes) {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            self.queries = self.queries.saturating_add(1);
            encode_dcs(&self.current)
        }

        /// Apply a DCS set string when policy allows sets.
        /// Returns true when the value changed hands; a
        /// malformed or policy-denied set leaves the current
        /// value untouched and is counted as refused.
        pub fn apply_set(&mut self, bytes: &[u8], policy: &Policy) -> bool {
            if !policy.allow_set {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            match parse_dcs(bytes) {
                Some(upss) if upss.validate() => {
                    self.current = upss;
                    self.sets = self.sets.saturating_add(1);
                    true
                }
                _ => {
                    self.refused = self.refused.saturating_add(1);
                    false
                }
            }
        }
    }

    /// Counts/shape only; the designator itself never appears.
    pub fn summary(state: &State) -> String {
        format!(
            "dec_upss size={} designator_bytes={} known={} queries={} sets={} refused={}",
            state.current.size.name(),
            state.current.designator.len().min(MAX_DESIGNATOR_BYTES),
            state.current.known_name().is_some(),
            state.queries,
            state.sets,
            state.refused
        )
    }
}

pub mod dec_display_extent {
    //! DECRQDE / DECRPDE: the displayed-extent report.
    //!
    //! A program can ask how much of the page memory is
    //! actually displayed with DECRQDE (`CSI " v`); the
    //! terminal answers DECRPDE:
    //! `CSI Ph ; Pw ; Ptop ; Pleft ; Ppage " w` — height and
    //! width of the displayed extent in lines/columns, the
    //! top and left margins of the display within page
    //! memory (1-based), and the page number. This is the
    //! report a program uses to discover that the window is
    //! showing only part of a larger page.
    //!
    //! `vt_geometry.rs` tracks cursor/margin geometry and
    //! `window_ops.rs` answers XTWINOPS size reports, but
    //! the DEC displayed-extent family was unmodelled. The
    //! model is pure: parse/encode the report, answer a
    //! request from a snapshot, and do checked extent
    //! geometry (area, containment, intersection) with the
    //! height×width product capped as a product.
    use super::{param_or, parse_csi_intermediate};

    /// Largest accepted request/report, in bytes.
    pub const MAX_REPORT_BYTES: usize = 64;
    /// Largest height or width, in lines/columns.
    pub const MAX_DIMENSION: u32 = 10_000;
    /// Product cap: height × width cells in one extent.
    pub const MAX_CELLS: u64 = 4_000_000;
    /// Largest page number.
    pub const MAX_PAGE: u32 = 255;

    /// A displayed extent. Fields are public, so consumers
    /// re-validate with [`Extent::validate`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Extent {
        pub height: u32,
        pub width: u32,
        /// Top margin within page memory, 1-based.
        pub top: u32,
        /// Left margin within page memory, 1-based.
        pub left: u32,
        pub page: u32,
    }

    impl Default for Extent {
        /// A plain 24×80 display at the page origin, page 1.
        fn default() -> Extent {
            Extent {
                height: 24,
                width: 80,
                top: 1,
                left: 1,
                page: 1,
            }
        }
    }

    impl Extent {
        pub fn new(height: u32, width: u32, top: u32, left: u32, page: u32) -> Option<Extent> {
            let extent = Extent {
                height,
                width,
                top,
                left,
                page,
            };
            extent.validate().then_some(extent)
        }

        pub fn validate(&self) -> bool {
            self.height >= 1
                && self.height <= MAX_DIMENSION
                && self.width >= 1
                && self.width <= MAX_DIMENSION
                && u64::from(self.height)
                    .checked_mul(u64::from(self.width))
                    .is_some_and(|cells| cells <= MAX_CELLS)
                && self.top >= 1
                && self.top <= MAX_DIMENSION
                && self.left >= 1
                && self.left <= MAX_DIMENSION
                && self.page >= 1
                && self.page <= MAX_PAGE
        }

        /// Displayed cell count, checked.
        pub fn cells(&self) -> Option<u64> {
            if !self.validate() {
                return None;
            }
            u64::from(self.height).checked_mul(u64::from(self.width))
        }

        /// Last displayed line (1-based, page coordinates),
        /// checked so a forged extent cannot wrap it.
        pub fn bottom(&self) -> Option<u32> {
            if !self.validate() {
                return None;
            }
            self.top.checked_add(self.height)?.checked_sub(1)
        }

        /// Last displayed column (1-based, page coordinates).
        pub fn right(&self) -> Option<u32> {
            if !self.validate() {
                return None;
            }
            self.left.checked_add(self.width)?.checked_sub(1)
        }

        /// Is page coordinate (`line`, `column`), 1-based,
        /// inside the displayed extent?
        pub fn contains(&self, line: u32, column: u32) -> bool {
            if !self.validate() {
                return false;
            }
            match (self.bottom(), self.right()) {
                (Some(bottom), Some(right)) => {
                    line >= self.top && line <= bottom && column >= self.left && column <= right
                }
                _ => false,
            }
        }

        /// Intersection of two extents on the same page, or
        /// `None` when they are on different pages, do not
        /// overlap, or either is forged/invalid. All edge
        /// arithmetic is checked.
        pub fn intersection(&self, other: &Extent) -> Option<Extent> {
            if !self.validate() || !other.validate() || self.page != other.page {
                return None;
            }
            let top = self.top.max(other.top);
            let left = self.left.max(other.left);
            let bottom = self.bottom()?.min(other.bottom()?);
            let right = self.right()?.min(other.right()?);
            if bottom < top || right < left {
                return None;
            }
            Extent::new(
                bottom.checked_sub(top)?.checked_add(1)?,
                right.checked_sub(left)?.checked_add(1)?,
                top,
                left,
                self.page,
            )
        }

        /// True when the display starts at the page origin
        /// (the common case: the whole page is shown).
        pub fn is_at_origin(&self) -> bool {
            self.validate() && self.top == 1 && self.left == 1
        }
    }

    /// True when `bytes` is exactly a DECRQDE request
    /// (`CSI " v`, no parameters).
    pub fn is_request(bytes: &[u8]) -> bool {
        match parse_csi_intermediate(bytes, Some(b'"'), b'v', 1, 0) {
            Some(params) => params.is_empty() || params == [None],
            None => false,
        }
    }

    /// Encode a DECRQDE request.
    pub fn encode_request() -> Vec<u8> {
        b"\x1b[\"v".to_vec()
    }

    /// Parse a DECRPDE report: exactly five fields, each
    /// present and in range, product capped. A request
    /// (`… " v`) is not a report and refuses here, so the
    /// two directions can never be confused into a loop.
    pub fn parse_report(bytes: &[u8]) -> Option<Extent> {
        if bytes.len() > MAX_REPORT_BYTES {
            return None;
        }
        let params = parse_csi_intermediate(bytes, Some(b'"'), b'w', 5, MAX_DIMENSION)?;
        if params.len() != 5 || params.iter().any(Option::is_none) {
            return None;
        }
        Extent::new(
            param_or(&params, 0, 0),
            param_or(&params, 1, 0),
            param_or(&params, 2, 0),
            param_or(&params, 3, 0),
            param_or(&params, 4, 0),
        )
    }

    /// Encode a DECRPDE report, re-validating first.
    pub fn encode_report(extent: &Extent) -> Option<Vec<u8>> {
        if !extent.validate() {
            return None;
        }
        Some(
            format!(
                "\x1b[{};{};{};{};{}\"w",
                extent.height, extent.width, extent.top, extent.left, extent.page
            )
            .into_bytes(),
        )
    }

    /// Answering state: the current displayed extent plus
    /// bounded counters.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct State {
        pub extent: Extent,
        pub requests: u64,
        pub refused: u64,
    }

    impl Default for State {
        fn default() -> State {
            State {
                extent: Extent::default(),
                requests: 0,
                refused: 0,
            }
        }
    }

    impl State {
        /// Answer one DECRQDE request from the snapshot.
        /// Anything else, including a report, is refused and
        /// counted rather than answered.
        pub fn answer(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
            if !is_request(bytes) {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            self.requests = self.requests.saturating_add(1);
            encode_report(&self.extent)
        }

        /// Replace the snapshot (window resized, page
        /// scrolled). A forged extent is refused and the old
        /// snapshot kept.
        pub fn update(&mut self, extent: Extent) -> bool {
            if !extent.validate() {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            self.extent = extent;
            true
        }
    }

    /// Counts/shape only.
    pub fn summary(state: &State) -> String {
        format!(
            "dec_display_extent height={} width={} cells={} at_origin={} page={} requests={} refused={}",
            state.extent.height.min(MAX_DIMENSION),
            state.extent.width.min(MAX_DIMENSION),
            state.extent.cells().unwrap_or(0),
            state.extent.is_at_origin(),
            state.extent.page.min(MAX_PAGE),
            state.requests,
            state.refused
        )
    }
}

#[cfg(test)]
mod tests {
    use super::dec_display_extent as extent;
    use super::dec_tparm as tparm;
    use super::dec_tst as tst;
    use super::dec_upss as upss;
    use super::mux_passthrough as mux;
    use super::termcap;

    // ---- mux_passthrough ----

    #[test]
    fn mux_tmux_roundtrip_osc_and_csi() {
        for inner in [
            &b"\x1b]52;c;aGk=\x07"[..],
            b"\x1b[?2026h",
            b"\x1b]10;?\x1b\\",
            b"\x1b_Gi=1;AAAA\x1b\\",
        ] {
            let wrapped = mux::encode(mux::MuxKind::Tmux, inner).unwrap();
            assert!(wrapped.starts_with(b"\x1bPtmux;"));
            assert!(wrapped.ends_with(b"\x1b\\"));
            let parsed = mux::parse(&wrapped).unwrap();
            assert_eq!(parsed.kind, mux::MuxKind::Tmux);
            assert_eq!(parsed.inner, inner);
            assert!(parsed.validate());
        }
    }

    #[test]
    fn mux_screen_roundtrip_and_generic_dcs_not_claimed() {
        let inner = b"\x1b]2;title\x07";
        let wrapped = mux::encode(mux::MuxKind::Screen, inner).unwrap();
        let parsed = mux::parse(&wrapped).unwrap();
        assert_eq!(parsed.kind, mux::MuxKind::Screen);
        assert_eq!(parsed.inner, inner);
        // A sixel DCS is not screen passthrough.
        assert!(mux::parse(b"\x1bP0;0;8q#0;2;0;0;0\x1b\\").is_none());
        // Plain text cannot be screen-wrapped.
        assert!(mux::encode(mux::MuxKind::Screen, b"hello").is_none());
    }

    #[test]
    fn mux_tmux_lone_esc_refused() {
        // Inner ESC not doubled: desynchronisation, refuse.
        assert!(mux::parse(b"\x1bPtmux;\x1b]52;c;eA==\x07\x1b\\").is_none());
        // Trailing bytes after ST refuse.
        let mut wrapped = mux::encode(mux::MuxKind::Tmux, b"\x1b[?25h").unwrap();
        wrapped.push(b'x');
        assert!(mux::parse(&wrapped).is_none());
        // Unterminated.
        assert!(mux::parse(b"\x1bPtmux;\x1b\x1b[?25h").is_none());
        assert!(mux::parse(b"").is_none());
        assert!(mux::parse(b"\x1bPtmux;\x1b\\").is_none());
    }

    #[test]
    fn mux_inner_classification_strict() {
        assert_eq!(mux::classify_inner(b"\x1b[1;2H"), Some(mux::InnerKind::Csi));
        assert_eq!(
            mux::classify_inner(b"\x1b]8;;https://example.invalid\x1b\\"),
            Some(mux::InnerKind::Osc)
        );
        assert_eq!(
            mux::classify_inner(b"plain text"),
            Some(mux::InnerKind::PlainText)
        );
        assert_eq!(
            mux::classify_inner(b"\x1b7"),
            Some(mux::InnerKind::EscSequence)
        );
        assert_eq!(
            mux::classify_inner(b"\x1b(B"),
            Some(mux::InnerKind::EscSequence)
        );
        // Mixed text + sequence, unterminated, controls: refuse.
        assert_eq!(mux::classify_inner(b"hi\x1b[1H"), None);
        assert_eq!(mux::classify_inner(b"\x1b]52;c;eA=="), None);
        assert_eq!(mux::classify_inner(b"\x1b[1Htrailing"), None);
        assert_eq!(mux::classify_inner(b"bad\x01text"), None);
        assert_eq!(mux::classify_inner(b""), None);
        assert_eq!(
            mux::classify_inner(&vec![b'a'; mux::MAX_INNER_BYTES + 1]),
            None
        );
    }

    #[test]
    fn mux_risk_tags() {
        assert_eq!(mux::inner_risk(b"\x1b]52;c;eA==\x07"), mux::Risk::Clipboard);
        assert_eq!(mux::inner_risk(b"\x1b]2;title\x07"), mux::Risk::HostUi);
        assert_eq!(
            mux::inner_risk(b"\x1b]8;;https://x.invalid\x07"),
            mux::Risk::HostUi
        );
        // A colour *query* elicits a response: opaque, not low (proof4).
        assert_eq!(mux::inner_risk(b"\x1b]10;?\x07"), mux::Risk::Opaque);
        // Mode sets are host state (proof4).
        assert_eq!(mux::inner_risk(b"\x1b[?2026h"), mux::Risk::HostUi);
        assert_eq!(mux::inner_risk(b"\x1b]9999;zz\x07"), mux::Risk::Opaque);
        assert_eq!(mux::inner_risk(b"\x1b_Gi=1;AA\x1b\\"), mux::Risk::Opaque);
        assert_eq!(mux::inner_risk(b"not a sequence\x01"), mux::Risk::Opaque);
        assert_eq!(mux::inner_risk(b"\x1b]1234567;x\x07"), mux::Risk::Opaque);
    }

    #[test]
    fn mux_policy_default_denies_clipboard_and_screen() {
        let policy = mux::Policy::default();
        let clip = mux::encode(mux::MuxKind::Tmux, b"\x1b]52;c;eA==\x07").unwrap();
        assert_eq!(
            mux::evaluate(&clip, &policy),
            mux::Decision::Deny(mux::Deny::Clipboard)
        );
        // Mode sets are host state (proof4): denied by
        // default, forwarded only under allow_host_ui.
        let sync = mux::encode(mux::MuxKind::Tmux, b"\x1b[?2026h").unwrap();
        assert_eq!(
            mux::evaluate(&sync, &policy),
            mux::Decision::Deny(mux::Deny::HostUi)
        );
        let host_ui = mux::Policy {
            allow_host_ui: true,
            ..policy
        };
        assert!(matches!(
            mux::evaluate(&sync, &host_ui),
            mux::Decision::Forward(_)
        ));
        let screen = mux::encode(mux::MuxKind::Screen, b"\x1b[?2026h").unwrap();
        assert_eq!(
            mux::evaluate(&screen, &policy),
            mux::Decision::Deny(mux::Deny::MuxNotAllowed)
        );
        assert_eq!(
            mux::evaluate(b"garbage", &policy),
            mux::Decision::Deny(mux::Deny::Malformed)
        );
        let text = mux::encode(mux::MuxKind::Tmux, b"hello").unwrap();
        assert_eq!(
            mux::evaluate(&text, &policy),
            mux::Decision::Deny(mux::Deny::PlainText)
        );
    }

    #[test]
    fn mux_policy_opt_ins_and_size_cap() {
        let mut policy = mux::Policy {
            allow_clipboard: true,
            allow_screen: true,
            max_inner: 4,
            ..mux::Policy::default()
        };
        let clip = mux::encode(mux::MuxKind::Tmux, b"\x1b]52;c;eA==\x07").unwrap();
        assert_eq!(
            mux::evaluate(&clip, &policy),
            mux::Decision::Deny(mux::Deny::TooLarge)
        );
        policy.max_inner = usize::MAX;
        assert!(matches!(
            mux::evaluate(&clip, &policy),
            mux::Decision::Forward(_)
        ));
        // ?25h is a mode set: host UI, needs its own opt-in.
        let screen = mux::encode(mux::MuxKind::Screen, b"\x1b[?25h").unwrap();
        assert_eq!(
            mux::evaluate(&screen, &policy),
            mux::Decision::Deny(mux::Deny::HostUi)
        );
        policy.allow_host_ui = true;
        assert!(matches!(
            mux::evaluate(&screen, &policy),
            mux::Decision::Forward(_)
        ));
    }

    #[test]
    fn mux_nested_tmux_unwrap_and_depth_cap() {
        let inner = b"\x1b]10;?\x07";
        let once = mux::encode(mux::MuxKind::Tmux, inner).unwrap();
        let twice = mux::encode(mux::MuxKind::Tmux, &once).unwrap();
        let nested = mux::unwrap_nested(&twice, 3).unwrap();
        assert_eq!(nested.depth(), 2);
        assert_eq!(nested.inner, inner);
        // Colour query elicits a response (proof4).
        assert_eq!(nested.risk(), mux::Risk::Opaque);
        // Depth cap below the actual nesting refuses whole.
        assert!(mux::unwrap_nested(&twice, 1).is_none());
        assert!(mux::unwrap_nested(&twice, 0).is_none());
        // A forged huge cap is clamped to MAX_NESTING.
        let thrice = mux::encode(mux::MuxKind::Tmux, &twice).unwrap();
        assert_eq!(mux::unwrap_nested(&thrice, usize::MAX).unwrap().depth(), 3);
        let four = mux::encode(mux::MuxKind::Tmux, &thrice).unwrap();
        assert!(mux::unwrap_nested(&four, usize::MAX).is_none());
    }

    #[test]
    fn mux_hostile_inputs_never_panic() {
        let policy = mux::Policy::default();
        let mut tally = mux::Tally::default();
        for len in [0usize, 1, 2, 3, 7, 64, 4096, 16384] {
            for fill in [0x00u8, 0x1b, b'P', 0xff] {
                let bytes = vec![fill; len];
                let _ = mux::parse(&bytes);
                let _ = mux::unwrap_nested(&bytes, 3);
                tally.record(&mux::evaluate(&bytes, &policy));
            }
        }
        // Doubled-ESC bomb past the inner cap.
        let mut bomb = b"\x1bPtmux;".to_vec();
        bomb.extend(std::iter::repeat_n(0x1b, 2 * (mux::MAX_INNER_BYTES + 16)));
        bomb.extend_from_slice(b"\x1b\\");
        assert!(mux::parse(&bomb).is_none());
        let text = mux::summary(&tally);
        assert!(text.starts_with("mux_passthrough forwarded="));
    }

    #[test]
    fn mux_encode_refuses_injection() {
        // Inner payloads that would break the framing.
        assert!(mux::encode(mux::MuxKind::Tmux, b"\x1b]52;c;eA==\x1b\\extra").is_none());
        assert!(mux::encode(mux::MuxKind::Tmux, b"a\x1b[1H").is_none());
        assert!(mux::encode(mux::MuxKind::Tmux, b"\x1b[1H\x01").is_none());
    }

    // ---- termcap ----

    #[test]
    fn termcap_parse_basic_entry() {
        let entry = termcap::parse_entry(
            "xterm|xterm-color|Xterm Terminal:am:co#80:li#24:cl=\\E[H\\E[J:tc=vt100:",
        )
        .unwrap();
        assert_eq!(entry.primary_name(), Some("xterm"));
        assert!(entry.matches("xterm-color"));
        assert!(entry.get_bool("am"));
        assert_eq!(entry.get_numeric("co"), Some(80));
        assert_eq!(entry.get_numeric("li"), Some(24));
        assert_eq!(entry.get_text("cl"), Some(&b"\x1b[H\x1b[J"[..]));
        assert_eq!(entry.tc_target(), Some("vt100"));
        assert!(entry.validate());
    }

    #[test]
    fn termcap_continuation_lines() {
        let entry =
            termcap::parse_entry("vt100|VT100:\\\n\t:am:co#80:\\\n\t:li#24:cl=\\E[H:").unwrap();
        assert_eq!(entry.get_numeric("li"), Some(24));
        assert!(entry.get_bool("am"));
    }

    #[test]
    fn termcap_escape_decoding() {
        let entry = termcap::parse_entry(
            "t|T:cl=\\E[H\\n\\r\\t\\b\\f\\s\\\\\\:\\,\\^:up=^[:dn=^J:bs=\\010:dl=\\E[M:",
        )
        .unwrap();
        assert_eq!(
            entry.get_text("cl"),
            Some(&b"\x1b[H\n\r\t\x08\x0c \\:,^"[..])
        );
        assert_eq!(entry.get_text("up"), Some(&b"\x1b"[..]));
        assert_eq!(entry.get_text("dn"), Some(&b"\n"[..]));
        assert_eq!(entry.get_text("bs"), Some(&b"\x08"[..]));
    }

    #[test]
    fn termcap_refuses_hostile_entries() {
        // Unknown escape, raw control, duplicate cap,
        // oversized numeric, bad names, second entry.
        assert!(termcap::parse_entry("t|T:cl=\\q:").is_none());
        assert!(termcap::parse_entry("t|T:cl=\x1b[H:").is_none());
        assert!(termcap::parse_entry("t|T:am:am:").is_none());
        assert!(termcap::parse_entry("t|T:co#99999999:").is_none());
        assert!(termcap::parse_entry("t|T:co#12x:").is_none());
        assert!(termcap::parse_entry(":am:").is_none());
        assert!(termcap::parse_entry("t|T:1x:").is_none());
        assert!(termcap::parse_entry("t|T:am:\nother|O:am:").is_none());
        assert!(termcap::parse_entry("t|T:tc=bad name:").is_none());
        assert!(termcap::parse_entry("t|T:tc#3:").is_none());
        assert!(termcap::parse_entry(&"x".repeat(termcap::MAX_ENTRY_BYTES + 1)).is_none());
        // Escape bomb past the string cap.
        let bomb = format!("t|T:cl={}:", "\\E".repeat(termcap::MAX_STRING_BYTES + 1));
        assert!(termcap::parse_entry(&bomb).is_none());
        // Octal overflow and NUL.
        assert!(termcap::parse_entry("t|T:cl=\\777:").is_none());
        assert!(termcap::parse_entry("t|T:cl=\\000:").is_none());
    }

    #[test]
    fn termcap_cancelled_capability() {
        let entry = termcap::parse_entry("t|T:am@:co#80:").unwrap();
        assert_eq!(entry.get("am"), Some(&termcap::CapKind::Cancelled));
        assert!(!entry.get_bool("am"));
        assert!(termcap::parse_entry("t|T:am@x:").is_none());
    }

    #[test]
    fn termcap_resolve_tc_chain_override_and_cancel() {
        let entries = vec![
            termcap::parse_entry("base|Base:am:co#80:li#24:cl=\\E[H:").unwrap(),
            termcap::parse_entry("mid|Mid:co#100:tc=base:").unwrap(),
            termcap::parse_entry("top|Top:am@:li#50:tc=mid:").unwrap(),
        ];
        let resolved = termcap::resolve(&entries, "top").unwrap();
        assert_eq!(resolved.chain, vec!["top", "mid", "base"]);
        assert_eq!(resolved.get_numeric("co"), Some(100));
        assert_eq!(resolved.get_numeric("li"), Some(50));
        assert_eq!(resolved.get_text("cl"), Some(&b"\x1b[H"[..]));
        // Cancelled in top blocks inheritance from base.
        assert_eq!(resolved.get("am"), None);
        // tc= never leaks into the result.
        assert_eq!(resolved.get("tc"), None);
        assert!(termcap::resolve(&entries, "missing").is_none());
        assert!(termcap::resolve(&entries, "bad name").is_none());
    }

    #[test]
    fn termcap_resolve_cycle_and_depth_refused() {
        let cyclic = vec![
            termcap::parse_entry("aa|AA:tc=bb:").unwrap(),
            termcap::parse_entry("bb|BB:tc=aa:").unwrap(),
        ];
        assert!(termcap::resolve(&cyclic, "aa").is_none());
        let self_tc = vec![termcap::parse_entry("aa|AA:tc=aa:").unwrap()];
        assert!(termcap::resolve(&self_tc, "aa").is_none());
        // Chain deeper than MAX_TC_DEPTH.
        let mut entries = Vec::new();
        for i in 0..(termcap::MAX_TC_DEPTH + 3) {
            let text = if i == termcap::MAX_TC_DEPTH + 2 {
                format!("e{i}|E{i}:am:")
            } else {
                format!("e{i}|E{i}:tc=e{}:", i + 1)
            };
            entries.push(termcap::parse_entry(&text).unwrap());
        }
        assert!(termcap::resolve(&entries, "e0").is_none());
        // A chain exactly at the depth resolves.
        let ok_at = format!("e{}", 2);
        assert!(termcap::resolve(&entries, &ok_at).is_some());
    }

    #[test]
    fn termcap_encode_roundtrip_and_sanitise() {
        let entry = termcap::parse_entry(
            "xterm|Xterm Terminal:am:co#80:cl=\\E[H\\E[J:se=\\E[27m\\s:xx=a\\:b\\,c^d:",
        )
        .unwrap();
        let encoded = termcap::encode_entry(&entry).unwrap();
        assert!(encoded.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        let reparsed = termcap::parse_entry(&encoded).unwrap();
        assert_eq!(reparsed, entry);
        // Display sanitiser neutralises controls.
        let shown = termcap::sanitize_for_display(b"\x1b]52;c;eA==\x07\x01").unwrap();
        assert_eq!(shown, "\\E]52;c;eA==\\007\\001");
        assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        assert!(
            termcap::sanitize_for_display(&vec![b'a'; termcap::MAX_STRING_BYTES + 1]).is_none()
        );
    }

    #[test]
    fn termcap_forged_entry_refused() {
        let forged = termcap::Entry {
            names: vec!["t".to_string()],
            caps: vec![termcap::Cap {
                name: "cl".to_string(),
                kind: termcap::CapKind::Text(vec![0x1b; termcap::MAX_STRING_BYTES + 1]),
            }],
        };
        assert!(!forged.validate());
        assert!(termcap::encode_entry(&forged).is_none());
        assert!(termcap::resolve(&[forged], "t").is_none());
        let summary =
            termcap::summary(&termcap::parse_entry("xterm|X:am:co#80:cl=\\E[H:").unwrap());
        assert!(summary.starts_with("termcap names=2 caps=3"));
        assert!(!summary.contains("xterm"));
    }

    // ---- dec_tparm ----

    #[test]
    fn tparm_request_parse_encode() {
        assert_eq!(
            tparm::parse_request(b"\x1b[0x"),
            Some(tparm::Request {
                unsolicited_on_change: false
            })
        );
        assert_eq!(
            tparm::parse_request(b"\x1b[1x"),
            Some(tparm::Request {
                unsolicited_on_change: true
            })
        );
        assert_eq!(
            tparm::parse_request(b"\x1b[x"),
            Some(tparm::Request {
                unsolicited_on_change: false
            })
        );
        assert!(tparm::parse_request(b"\x1b[2x").is_none());
        assert!(tparm::parse_request(b"\x1b[0;1x").is_none());
        assert!(tparm::parse_request(b"\x1b[?0x").is_none());
        assert_eq!(
            tparm::encode_request(tparm::Request {
                unsolicited_on_change: true
            }),
            b"\x1b[1x"
        );
    }

    #[test]
    fn tparm_report_roundtrip() {
        let report = tparm::Report {
            unsolicited: true,
            parity: tparm::Parity::Even,
            bits: 7,
            transmit_code: 14,
            receive_code: 12,
            clock_multiplier: 16,
            flags: 0b11,
        };
        let bytes = tparm::encode_report(&report).unwrap();
        assert_eq!(bytes, b"\x1b[3;3;7;14;12;16;3x");
        assert_eq!(tparm::parse_report(&bytes), Some(report));
        assert!(report.is_split_speed());
        assert_eq!(report.transmit_baud_tenths(), Some(96_000));
        assert_eq!(report.receive_baud_tenths(), Some(36_000));
    }

    #[test]
    fn tparm_report_refuses_out_of_range() {
        for bad in [
            &b"\x1b[2;1;8;14;14;1x"[..],   // short
            b"\x1b[2;1;8;14;14;1;0;0x",    // long
            b"\x1b[4;1;8;14;14;1;0x",      // sol
            b"\x1b[2;9;8;14;14;1;0x",      // parity
            b"\x1b[2;1;9;14;14;1;0x",      // bits
            b"\x1b[2;1;8;16;14;1;0x",      // speed code
            b"\x1b[2;1;8;14;14;256;0x",    // multiplier
            b"\x1b[2;1;8;14;14;1;4x",      // unknown flag bit
            b"\x1b[2;;8;14;14;1;0x",       // empty field
            b"\x1b[99999999999999999999x", // overflow digits
        ] {
            assert!(tparm::parse_report(bad).is_none(), "{bad:?}");
        }
        let forged = tparm::Report {
            bits: 9,
            ..tparm::Report::default()
        };
        assert!(tparm::encode_report(&forged).is_none());
    }

    #[test]
    fn tparm_speed_table_both_ways() {
        assert_eq!(tparm::baud_tenths_for_code(0), Some(500));
        assert_eq!(tparm::baud_tenths_for_code(3), Some(1345));
        assert_eq!(tparm::baud_tenths_for_code(15), Some(192_000));
        assert_eq!(tparm::baud_tenths_for_code(16), None);
        assert_eq!(tparm::code_for_baud_tenths(96_000), Some(14));
        assert_eq!(tparm::code_for_baud_tenths(1345), Some(3));
        assert_eq!(tparm::code_for_baud_tenths(57_600), None);
        for code in 0..=tparm::MAX_SPEED_CODE {
            let baud = tparm::baud_tenths_for_code(code).unwrap();
            assert_eq!(tparm::code_for_baud_tenths(baud), Some(code));
        }
    }

    #[test]
    fn tparm_state_answer_and_unsolicited() {
        let mut state = tparm::State::default();
        let reply = state.answer(b"\x1b[1x").unwrap();
        assert_eq!(tparm::parse_report(&reply).unwrap().unsolicited, false);
        assert!(state.unsolicited_on_change);
        // A report is never answered as a request.
        assert!(state.answer(&reply).is_none());
        assert!(state.answer(b"garbage").is_none());
        assert_eq!(state.requests, 1);
        assert_eq!(state.refused, 2);
        // Change now produces an unsolicited report.
        let changed = tparm::Report {
            bits: 7,
            ..tparm::Report::default()
        };
        let unsolicited = state.update(changed).unwrap();
        assert!(tparm::parse_report(&unsolicited).unwrap().unsolicited);
        // Forged update refused, old parameters kept.
        let forged = tparm::Report {
            transmit_code: 99,
            ..changed
        };
        assert!(state.update(forged).is_none());
        assert_eq!(state.report.bits, 7);
        assert!(tparm::summary(&state).starts_with("dec_tparm requests=1"));
    }

    #[test]
    fn tparm_no_unsolicited_when_not_asked() {
        let mut state = tparm::State::default();
        let _ = state.answer(b"\x1b[0x").unwrap();
        assert!(state.update(tparm::Report::default()).is_none());
    }

    // ---- dec_tst ----

    #[test]
    fn tst_parse_and_encode() {
        assert_eq!(tst::parse_request(b"\x1b[2;1y"), Some(1));
        assert_eq!(tst::parse_request(b"\x1b[2;9y"), Some(9));
        assert_eq!(tst::parse_request(b"\x1b[2;31y"), Some(31));
        assert!(tst::parse_request(b"\x1b[2;0y").is_none());
        assert!(tst::parse_request(b"\x1b[2;32y").is_none());
        assert!(tst::parse_request(b"\x1b[1;1y").is_none());
        assert!(tst::parse_request(b"\x1b[2y").is_none());
        assert!(tst::parse_request(b"\x1b[2;1;2y").is_none());
        assert_eq!(tst::encode_request(9).unwrap(), b"\x1b[2;9y");
        assert!(tst::encode_request(0).is_none());
        assert!(tst::encode_request(64).is_none());
    }

    #[test]
    fn tst_plan_disruptive_classification() {
        let plan = tst::Plan::from_mask(1 | 16).unwrap();
        assert!(!plan.disruptive);
        assert!(!plan.requires_confirmation);
        assert_eq!(plan.tests.len(), 2);
        let plan = tst::Plan::from_mask(1 | 2).unwrap();
        assert!(plan.disruptive);
        assert!(plan.requires_confirmation);
        assert!(tst::Plan::from_mask(0).is_none());
        assert!(tst::Plan::from_mask(32).is_none());
        let forged = tst::Plan {
            mask: 1,
            tests: vec![tst::Test::PrinterPort],
            disruptive: false,
            requires_confirmation: false,
        };
        assert!(!forged.validate());
    }

    #[test]
    fn tst_policy_default_only_power_up() {
        let policy = tst::Policy::default();
        let mut limiter = tst::RateLimiter::default();
        assert!(matches!(
            tst::evaluate(b"\x1b[2;1y", &policy, &mut limiter, 0, false),
            tst::Decision::Run(_)
        ));
        assert_eq!(
            tst::evaluate(b"\x1b[2;2y", &policy, &mut limiter, 60_000, true),
            tst::Decision::Deny(tst::Deny::Forbidden(tst::Test::DataLoopback))
        );
        assert_eq!(
            tst::evaluate(b"junk", &policy, &mut limiter, 60_000, true),
            tst::Decision::Deny(tst::Deny::Malformed)
        );
    }

    #[test]
    fn tst_confirmation_gate_and_limiter_charging() {
        let policy = tst::Policy {
            allow_data_loopback: true,
            ..tst::Policy::default()
        };
        let mut limiter = tst::RateLimiter::new(2, 60_000, 10_000);
        // Unconfirmed disruptive test: no run, no charge.
        assert!(matches!(
            tst::evaluate(b"\x1b[2;2y", &policy, &mut limiter, 0, false),
            tst::Decision::NeedsConfirmation(_)
        ));
        assert_eq!(limiter.recorded_runs(), 0);
        // Confirmed: runs and charges.
        assert!(matches!(
            tst::evaluate(b"\x1b[2;2y", &policy, &mut limiter, 0, true),
            tst::Decision::Run(_)
        ));
        // Too soon after: rate limited, not charged again.
        assert_eq!(
            tst::evaluate(b"\x1b[2;1y", &policy, &mut limiter, 5_000, true),
            tst::Decision::Deny(tst::Deny::RateLimited)
        );
        assert_eq!(limiter.recorded_runs(), 1);
        // After the interval: runs; window now full (2).
        assert!(matches!(
            tst::evaluate(b"\x1b[2;1y", &policy, &mut limiter, 10_000, true),
            tst::Decision::Run(_)
        ));
        assert_eq!(
            tst::evaluate(b"\x1b[2;1y", &policy, &mut limiter, 30_000, true),
            tst::Decision::Deny(tst::Deny::RateLimited)
        );
        // After the window slides past both runs: runs again.
        assert!(matches!(
            tst::evaluate(b"\x1b[2;1y", &policy, &mut limiter, 70_001, true),
            tst::Decision::Run(_)
        ));
    }

    #[test]
    fn tst_limiter_backwards_clock_is_stricter() {
        let mut limiter = tst::RateLimiter::new(3, 60_000, 10_000);
        limiter.record(100_000);
        assert!(!limiter.allows(50_000));
        assert!(!limiter.allows(100_000));
        assert!(limiter.allows(110_000));
        // Forged limits clamp to the ring.
        let huge = tst::RateLimiter::new(usize::MAX, 60_000, 0);
        assert_eq!(huge.max_runs, tst::MAX_REMEMBERED_RUNS);
        let mut tally = tst::Tally::default();
        tally.record(&tst::Decision::Deny(tst::Deny::RateLimited));
        assert!(tst::summary(&tally, &limiter).contains("rate_limited=1"));
    }

    // ---- dec_upss ----

    #[test]
    fn upss_request_and_dcs_roundtrip() {
        assert!(upss::is_request(b"\x1b[&u"));
        assert!(!upss::is_request(b"\x1b[1&u"));
        assert!(!upss::is_request(b"\x1b[&v"));
        assert_eq!(upss::encode_request(), b"\x1b[&u");
        let value = upss::Upss::new(upss::CharsetSize::Chars94, b"%5").unwrap();
        let bytes = upss::encode_dcs(&value).unwrap();
        assert_eq!(bytes, b"\x1bP0!u%5\x1b\\");
        assert_eq!(upss::parse_dcs(&bytes), Some(value.clone()));
        assert_eq!(value.known_name(), Some("DEC Supplemental"));
        assert_eq!(value.designator_str(), Some("%5"));
        let value96 = upss::Upss::new(upss::CharsetSize::Chars96, b"&4").unwrap();
        assert_eq!(
            upss::parse_dcs(&upss::encode_dcs(&value96).unwrap()),
            Some(value96)
        );
    }

    #[test]
    fn upss_designator_validation() {
        assert!(upss::valid_designator(b"B"));
        assert!(upss::valid_designator(b"%5"));
        assert!(upss::valid_designator(b"!\"#x"));
        assert!(!upss::valid_designator(b""));
        assert!(!upss::valid_designator(b"%55"));
        assert!(!upss::valid_designator(b"5%"));
        assert!(!upss::valid_designator(b"\x1b["));
        assert!(!upss::valid_designator(b"toolong!"));
        assert!(!upss::valid_designator(&[0x7f]));
    }

    #[test]
    fn upss_parse_refuses_hostile_dcs() {
        assert!(upss::parse_dcs(b"\x1bP2!u%5\x1b\\").is_none());
        assert!(upss::parse_dcs(b"\x1bP0!v%5\x1b\\").is_none());
        assert!(upss::parse_dcs(b"\x1bP0!u\x1b\\").is_none());
        assert!(upss::parse_dcs(b"\x1bP0!u%5").is_none());
        assert!(upss::parse_dcs(b"\x1bP0!u%5\x1b\\trailing").is_none());
        let long = format!("\x1bP0!u{}\x1b\\", "%".repeat(64));
        assert!(upss::parse_dcs(long.as_bytes()).is_none());
        let forged = upss::Upss {
            size: upss::CharsetSize::Chars94,
            designator: b"\x1b]52".to_vec(),
        };
        assert!(upss::encode_dcs(&forged).is_none());
        assert_eq!(forged.designator_str(), None);
    }

    #[test]
    fn upss_state_policy_gates() {
        let mut state = upss::State::default();
        let policy = upss::Policy::default();
        let reply = state.answer_query(b"\x1b[&u", &policy).unwrap();
        assert_eq!(upss::parse_dcs(&reply), Some(upss::Upss::default()));
        // Set denied by default; value unchanged.
        assert!(!state.apply_set(b"\x1bP1!u&4\x1b\\", &policy));
        assert_eq!(state.current, upss::Upss::default());
        // Opt-in set works; malformed set does not.
        let permissive = upss::Policy {
            allow_set: true,
            allow_query: true,
        };
        assert!(state.apply_set(b"\x1bP1!u&4\x1b\\", &permissive));
        assert_eq!(state.current.size, upss::CharsetSize::Chars96);
        assert!(!state.apply_set(b"junk", &permissive));
        // Query denied by policy is counted, not answered.
        let no_query = upss::Policy {
            allow_set: false,
            allow_query: false,
        };
        assert!(state.answer_query(b"\x1b[&u", &no_query).is_none());
        assert_eq!(state.queries, 1);
        assert_eq!(state.sets, 1);
        assert_eq!(state.refused, 3);
        let text = upss::summary(&state);
        assert!(text.starts_with("dec_upss size=96"));
        assert!(!text.contains("&4"));
    }

    // ---- dec_display_extent ----

    #[test]
    fn extent_request_and_report_roundtrip() {
        assert!(extent::is_request(b"\x1b[\"v"));
        assert!(!extent::is_request(b"\x1b[1\"v"));
        assert_eq!(extent::encode_request(), b"\x1b[\"v");
        let value = extent::Extent::new(24, 80, 1, 1, 1).unwrap();
        let bytes = extent::encode_report(&value).unwrap();
        assert_eq!(bytes, b"\x1b[24;80;1;1;1\"w");
        assert_eq!(extent::parse_report(&bytes), Some(value));
        // A request is not a report and vice versa.
        assert!(extent::parse_report(b"\x1b[\"v").is_none());
        assert!(!extent::is_request(&bytes));
    }

    #[test]
    fn extent_validation_and_product_cap() {
        assert!(extent::Extent::new(0, 80, 1, 1, 1).is_none());
        assert!(extent::Extent::new(24, 0, 1, 1, 1).is_none());
        assert!(extent::Extent::new(24, 80, 0, 1, 1).is_none());
        assert!(extent::Extent::new(24, 80, 1, 1, 0).is_none());
        assert!(extent::Extent::new(24, 80, 1, 1, 256).is_none());
        // Each dimension legal, product over the cap.
        assert!(extent::Extent::new(10_000, 10_000, 1, 1, 1).is_none());
        assert!(extent::Extent::new(2_000, 2_000, 1, 1, 1).is_some());
        for bad in [
            &b"\x1b[24;80;1;1\"w"[..],
            b"\x1b[24;80;1;1;1;1\"w",
            b"\x1b[24;;1;1;1\"w",
            b"\x1b[10001;80;1;1;1\"w",
            b"\x1b[24;80;1;1;999\"w",
        ] {
            assert!(extent::parse_report(bad).is_none(), "{bad:?}");
        }
        let forged = extent::Extent {
            height: u32::MAX,
            ..extent::Extent::default()
        };
        assert!(extent::encode_report(&forged).is_none());
        assert_eq!(forged.cells(), None);
        assert!(!forged.contains(1, 1));
    }

    #[test]
    fn extent_geometry() {
        let value = extent::Extent::new(24, 80, 5, 10, 2).unwrap();
        assert_eq!(value.cells(), Some(1920));
        assert_eq!(value.bottom(), Some(28));
        assert_eq!(value.right(), Some(89));
        assert!(value.contains(5, 10));
        assert!(value.contains(28, 89));
        assert!(!value.contains(4, 10));
        assert!(!value.contains(28, 90));
        assert!(!value.is_at_origin());
        assert!(extent::Extent::default().is_at_origin());
    }

    #[test]
    fn extent_intersection() {
        let a = extent::Extent::new(24, 80, 1, 1, 1).unwrap();
        let b = extent::Extent::new(24, 80, 13, 41, 1).unwrap();
        let both = a.intersection(&b).unwrap();
        assert_eq!(both, extent::Extent::new(12, 40, 13, 41, 1).unwrap());
        // Disjoint and different-page extents do not intersect.
        let far = extent::Extent::new(10, 10, 100, 100, 1).unwrap();
        assert!(a.intersection(&far).is_none());
        let other_page = extent::Extent::new(24, 80, 1, 1, 2).unwrap();
        assert!(a.intersection(&other_page).is_none());
        // Edge-adjacent (touching at a corner cell) overlaps by one.
        let corner = extent::Extent::new(10, 10, 24, 80, 1).unwrap();
        assert_eq!(
            a.intersection(&corner),
            extent::Extent::new(1, 1, 24, 80, 1)
        );
    }

    #[test]
    fn extent_state_answer_and_update() {
        let mut state = extent::State::default();
        let reply = state.answer(b"\x1b[\"v").unwrap();
        assert_eq!(
            extent::parse_report(&reply),
            Some(extent::Extent::default())
        );
        assert!(state.answer(&reply).is_none());
        assert!(state.answer(b"junk").is_none());
        assert_eq!(state.requests, 1);
        assert_eq!(state.refused, 2);
        assert!(state.update(extent::Extent::new(50, 132, 1, 1, 1).unwrap()));
        let reply = state.answer(b"\x1b[\"v").unwrap();
        assert_eq!(extent::parse_report(&reply).unwrap().width, 132);
        let forged = extent::Extent {
            width: 0,
            ..state.extent
        };
        assert!(!state.update(forged));
        assert_eq!(state.extent.width, 132);
        assert!(extent::summary(&state).starts_with("dec_display_extent height=50"));
    }

    #[test]
    fn hostile_sweep_all_parsers() {
        // Deterministic pseudo-random bytes through every
        // parser in this module: none may panic.
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..2000 {
            let len = (next() % 96) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            let _ = mux::parse(&bytes);
            let _ = mux::classify_inner(&bytes);
            let _ = mux::inner_risk(&bytes);
            let _ = tparm::parse_request(&bytes);
            let _ = tparm::parse_report(&bytes);
            let _ = tst::parse_request(&bytes);
            let _ = upss::is_request(&bytes);
            let _ = upss::parse_dcs(&bytes);
            let _ = extent::is_request(&bytes);
            let _ = extent::parse_report(&bytes);
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = termcap::parse_entry(text);
            }
        }
        // Structured prefixes with hostile tails.
        for prefix in [
            &b"\x1bPtmux;"[..],
            b"\x1b[2;",
            b"\x1bP0!u",
            b"\x1b[24;80;",
            b"xterm:cl=",
        ] {
            for tail_len in [0usize, 1, 17, 300] {
                let mut bytes = prefix.to_vec();
                bytes.extend(std::iter::repeat_n(0x1b, tail_len));
                let _ = mux::parse(&bytes);
                let _ = tst::parse_request(&bytes);
                let _ = upss::parse_dcs(&bytes);
                let _ = extent::parse_report(&bytes);
            }
        }
    }
}
