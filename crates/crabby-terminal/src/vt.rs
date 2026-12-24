//! VT/ANSI escape-sequence scanning, classification, and sanitising.
//!
//! The shared VT grid (`crate::core`) *executes* escape sequences as
//! they arrive from a PTY. Several other places in this crate need to
//! reason about sequences without executing them: transcript and
//! recording export (what may safely be written to a file another
//! terminal will later replay), agent-facing output reads (text an
//! LLM or a log should see, not a terminal program), paste/title
//! screening, and diagnostics ("what did that program just ask the
//! terminal to do?"). Those consumers previously had ad-hoc strippers
//! or none at all; this module is the one bounded, hostile-input-safe
//! scanner underneath them.
//!
//! Design rules, mirroring the rest of the crate:
//!
//! - **Byte-oriented and total.** [`scan`] accepts arbitrary bytes
//!   (invalid UTF-8, truncated sequences, lone `ESC` at end of
//!   input) and always terminates, never panics, and never allocates
//!   proportionally to anything but the input it was handed — which
//!   is itself capped by [`MAX_SCAN_BYTES`] / [`ScanLimits`].
//! - **Caps everywhere.** A CSI with ten thousand parameters, an OSC
//!   string that never terminates, or a DCS payload of megabytes must
//!   be reported as oversized/truncated, not buffered forever.
//! - **Classification, not execution.** Each sequence is labelled
//!   with what it *would* do ([`SequenceKind`]) and a coarse
//!   [`Risk`] so a caller can apply policy: plain SGR colour is
//!   benign, an OSC 52 clipboard query or a window-manipulation
//!   `CSI … t` is not, and device-attribute queries elicit a
//!   *response* on the input stream, which matters when replaying
//!   captured output into a live terminal.
//! - **Sanitising is explicit.** [`strip_sequences`] returns plain
//!   text; [`sanitize_for_replay`] keeps only sequences a policy
//!   allows and drops the rest, so exported material cannot smuggle
//!   clipboard writes or title spoofs into whoever replays it.
//!
//! Grammar follows ECMA-48 / the VT510 manual as implemented by
//! xterm: `CSI` (`ESC [`), `OSC` (`ESC ]`), `DCS` (`ESC P`), `APC`
//! (`ESC _`), `PM` (`ESC ^`), `SOS` (`ESC X`), `nF`/`Fe`/`Fs` escape
//! sequences, C0 controls, and the C1 range (both the single-byte
//! forms `0x9B` etc. and their `ESC`-prefixed equivalents). String
//! sequences end at `ST` (`ESC \` or `0x9C`); OSC additionally ends
//! at `BEL`, as every terminal in practice allows.

/// Default ceiling on bytes [`scan`] will examine. Output beyond
/// this is reported via [`ScanReport::truncated_input`] instead of
/// being processed, so a caller handing us a whole scrollback dump
/// cannot make the scanner allocate unboundedly.
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;
/// Default ceiling on one string sequence's payload (OSC/DCS/APC/…).
pub const MAX_STRING_BYTES: usize = 64 * 1024;
/// Default ceiling on CSI parameter bytes (`0x30`–`0x3F`).
pub const MAX_CSI_PARAM_BYTES: usize = 256;
/// Default ceiling on the number of sequences reported. Past this,
/// scanning stops and [`ScanReport::truncated_input`] is set; the
/// count of sequences *seen* is still exact up to the cap.
pub const MAX_SEQUENCES: usize = 65_536;
/// Largest CSI parameter value retained; larger values saturate
/// (xterm clamps similarly) rather than overflowing.
pub const MAX_PARAM_VALUE: u32 = 65_535;

const ESC: u8 = 0x1B;
const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1A;

/// Caller-tunable caps for [`scan_with_limits`]. The defaults are
/// the `MAX_*` constants above; a caller screening a tab title can
/// tighten them, a recording importer can loosen the string cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_input_bytes: usize,
    pub max_string_bytes: usize,
    pub max_csi_param_bytes: usize,
    pub max_sequences: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            max_input_bytes: MAX_SCAN_BYTES,
            max_string_bytes: MAX_STRING_BYTES,
            max_csi_param_bytes: MAX_CSI_PARAM_BYTES,
            max_sequences: MAX_SEQUENCES,
        }
    }
}

/// What a sequence would do if a terminal executed it. Coarse on
/// purpose: policy decisions ("may this be replayed?", "must the
/// user be told?") need the family, not every final byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SequenceKind {
    /// Printable text run (valid UTF-8; invalid bytes are reported
    /// separately as [`SequenceKind::InvalidBytes`]).
    Text,
    /// Bytes that are not valid UTF-8 and not part of a sequence.
    InvalidBytes,
    /// C0 control (`\n`, `\r`, `\t`, `BEL`, …) or DEL.
    Control,
    /// SGR: `CSI … m` — colours and text attributes.
    Sgr,
    /// Cursor motion / positioning (`CSI A/B/C/D/E/F/G/H/d/e/…`).
    Cursor,
    /// Erase / insert / delete lines and characters, scroll regions.
    Edit,
    /// Mode set/reset, including DEC private modes (`CSI ? … h/l`):
    /// alternate screen, bracketed paste, mouse reporting, …
    Mode,
    /// A query the terminal answers on its input stream: DA, DSR,
    /// DECRQM, window-size reports, colour queries. Replaying one
    /// into a live terminal injects a response as if typed.
    Query,
    /// Window manipulation (`CSI … t`): resize, move, raise,
    /// title-stack push/pop, text-area reports.
    Window,
    /// OSC 0/1/2 — window/icon title.
    Title,
    /// OSC 7 / 9;9 / 1337;CurrentDir — working-directory report.
    WorkingDirectory,
    /// OSC 8 — explicit hyperlink.
    Hyperlink,
    /// Clipboard read/write in any spelling: OSC 52, kitty
    /// OSC 5522, iTerm2 OSC 1337 copy capture
    /// (`CopyToClipboard`/`EndCopy`).
    Clipboard,
    /// OSC 133 / 633 / 3008 — shell-integration marks and
    /// systemd context records.
    ShellIntegration,
    /// Palette / foreground / background / tab colour and
    /// pointer-shape *sets* (OSC 4/6/10/11/12/21/22/…).
    /// The query forms of the same numbers are
    /// [`SequenceKind::Query`].
    Color,
    /// OSC 777 / 9 (non-`9;9`, non-`9;4`) / 99 — desktop
    /// notification.
    Notification,
    /// A host action with no benign replay meaning: OSC
    /// 1337 host commands (`StealFocus`, `SetProfile`,
    /// `ClearScrollback`, `File=` download, …), legacy
    /// default-deny OSC 3/20/50/51, media copy / printer
    /// control (`CSI … i`), DEC macro invocation
    /// (`CSI Pid * z` — stored input), DECTST, locator
    /// enable, and full reset (`ESC c` RIS).
    HostCommand,
    /// An OSC payload whose command number (or 1337
    /// sub-command) this crate does not recognise.
    /// Unrecognised is unreviewed, so its risk is
    /// [`Risk::Sensitive`], never merely stateful: a future
    /// or vendor clipboard/host command must not ride
    /// through a replay sanitiser by default.
    OscOther,
    /// DCS — device control string (XTGETTCAP, sixel, DECRQSS…).
    Dcs,
    /// APC — application program command (kitty graphics, …).
    Apc,
    /// PM / SOS string sequences; no terminal in common use acts on
    /// them, but they must be skipped correctly.
    StringOther,
    /// Character-set designation / locking shifts (`ESC ( B`, …).
    Charset,
    /// Other `ESC` sequences: save/restore cursor, index,
    /// keypad modes, … (`ESC c` RIS is
    /// [`SequenceKind::HostCommand`].)
    EscapeOther,
    /// A sequence cut off by end-of-input, `CAN`/`SUB`, or a cap.
    /// Always reported, never silently swallowed.
    Malformed,
}

/// How much a sequence should worry a policy layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Risk {
    /// Text, cursor motion, SGR: safe to display or replay.
    Benign,
    /// Changes terminal state a replay would inherit (modes,
    /// charset, title, hyperlinks, colours). Usually fine, worth
    /// knowing about in an export.
    Stateful,
    /// Reaches outside the pane or elicits input: clipboard access,
    /// window manipulation, notifications, queries that inject a
    /// response, full reset. Strip before replay/sharing.
    Sensitive,
    /// Malformed or oversized input; treat as hostile until proven
    /// otherwise.
    Malformed,
}

/// The one risk table for sequence kinds. `vt_stream`
/// delegates here; the two scanners must never disagree
/// about how dangerous the same sequence is (proof round 4:
/// they disagreed on DCS/APC, invalid bytes, cwd reports
/// and shell marks).
pub fn kind_risk(kind: SequenceKind) -> Risk {
    match kind {
        SequenceKind::Text
        | SequenceKind::Control
        | SequenceKind::Sgr
        | SequenceKind::Cursor
        | SequenceKind::Edit => Risk::Benign,
        // Cwd reports and shell marks are spoofable state a
        // replay would inherit, not benign text.
        SequenceKind::Mode
        | SequenceKind::Title
        | SequenceKind::WorkingDirectory
        | SequenceKind::Hyperlink
        | SequenceKind::ShellIntegration
        | SequenceKind::Color
        | SequenceKind::Charset
        | SequenceKind::EscapeOther
        | SequenceKind::StringOther => Risk::Stateful,
        SequenceKind::Query
        | SequenceKind::Window
        | SequenceKind::Clipboard
        | SequenceKind::Notification
        | SequenceKind::HostCommand
        | SequenceKind::OscOther
        | SequenceKind::Dcs
        | SequenceKind::Apc => Risk::Sensitive,
        SequenceKind::InvalidBytes | SequenceKind::Malformed => Risk::Malformed,
    }
}

/// One scanned unit. `start..end` is the byte range in the input;
/// the payload accessors interpret it without copying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sequence {
    pub kind: SequenceKind,
    pub start: usize,
    pub end: usize,
    /// For CSI: the final byte (`0x40`–`0x7E`). For `ESC`
    /// sequences: the final byte. `None` for text/strings/controls.
    pub final_byte: Option<u8>,
    /// For CSI: private-marker byte (`?`, `>`, `=`, `<`) if present.
    pub private_marker: Option<u8>,
    /// Intermediate bytes (`0x20`–`0x2F`, at most 8) for CSI
    /// and ESC sequences: `$` in `CSI … $ t`, ` ` in
    /// `CSI Ps SP q`, `(` in `ESC ( B`. Recorded because
    /// the final byte alone does not determine the kind
    /// (proof 14): plain `CSI t` is a window op, `CSI $ t`
    /// a benign rect op, and a record that cannot tell them
    /// apart cannot be trusted at the benign risk.
    pub intermediates: Vec<u8>,
    /// For OSC: the numeric command (`52` in `OSC 52;…`), if the
    /// payload starts with one.
    pub osc_command: Option<u32>,
    /// For OSC commands whose sub-form decides the kind
    /// (OSC 9 notification vs 9;9 cwd vs 9;4 progress,
    /// colour query vs set, OSC 1337 sub-commands, OSC 50
    /// query vs set): the canonical sub-form tag the
    /// scanner saw (`"notification"`, `"cwd"`,
    /// `"progress"`, `"query"`, `"set"`, `"clipboard"`,
    /// `"host"`), `None` when the command alone decides
    /// the kind. Recorded because `osc_command` alone
    /// cannot tell a Sensitive sub-form from a Stateful
    /// one (proof15, the OSC analogue of `intermediates`):
    /// a record claiming the Stateful kind without the
    /// matching tag is Malformed, never downgraded.
    pub osc_subform: Option<&'static str>,
    /// True when a cap cut this sequence short or it was never
    /// terminated. The bytes are still consumed so scanning can
    /// resynchronise at a known point.
    pub truncated: bool,
}

impl Sequence {
    /// The raw bytes of this unit within `input`.
    pub fn bytes<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        input.get(self.start..self.end).unwrap_or(&[])
    }

    pub fn risk(&self) -> Risk {
        if self.truncated || self.kind == SequenceKind::Malformed || self.start >= self.end {
            return Risk::Malformed;
        }
        // Fields are public: a forged record whose kind
        // disagrees with its command/marker/intermediate
        // fields is malformed, never the benign kind it
        // claims (proofs 12-14).
        if self.intermediates.len() > 8
            || !self.intermediates.iter().all(|b| (0x20..=0x2F).contains(b))
        {
            return Risk::Malformed;
        }
        if self
            .private_marker
            .is_some_and(|m| !matches!(m, b'?' | b'>' | b'=' | b'<'))
        {
            return Risk::Malformed;
        }
        let osc_ok = match self.kind {
            SequenceKind::Title => matches!(self.osc_command, Some(0..=2)),
            SequenceKind::WorkingDirectory => {
                matches!(self.osc_command, Some(7 | 9 | 1337))
            }
            SequenceKind::Hyperlink => self.osc_command == Some(8),
            SequenceKind::Clipboard => {
                matches!(self.osc_command, Some(52 | 5522 | 1337))
            }
            SequenceKind::ShellIntegration => {
                matches!(self.osc_command, Some(133 | 633 | 3008))
            }
            SequenceKind::Color => matches!(
                self.osc_command,
                Some(4..=6 | 10..=19 | 21 | 22 | 104..=106 | 110..=119)
            ),
            SequenceKind::Notification => {
                matches!(self.osc_command, Some(9 | 99 | 777))
            }
            // Query/HostCommand/OscOther accept only the
            // OSC numbers the classifier can actually emit
            // for them (proof15): a Query record carrying a
            // title command is a forged record, Malformed
            // like every other shape lie, not merely
            // Sensitive. `None` is the CSI/ESC/ENQ form.
            SequenceKind::Query => matches!(
                self.osc_command,
                None | Some(4 | 5 | 10..=19 | 21 | 22 | 50 | 1337)
            ),
            SequenceKind::HostCommand => {
                matches!(self.osc_command, None | Some(3 | 20 | 50 | 51 | 1337))
            }
            SequenceKind::OscOther => match self.osc_command {
                None => true,
                Some(cmd) => !matches!(
                    cmd,
                    0..=22
                        | 50..=52
                        | 66
                        | 99
                        | 104..=106
                        | 110..=119
                        | 133
                        | 633
                        | 777
                        | 1337
                        | 3008
                        | 5522
                ),
            },
            // OSC 66 text sizing rides as Sgr; OSC 9;4
            // progress rides as Mode.
            SequenceKind::Sgr => matches!(self.osc_command, None | Some(66)),
            SequenceKind::Mode => matches!(self.osc_command, None | Some(9)),
            _ => self.osc_command.is_none(),
        };
        if !osc_ok {
            return Risk::Malformed;
        }
        let inter = self.intermediates.as_slice();
        let fin = self.final_byte;
        let plain = inter.is_empty() && self.private_marker.is_none();
        // Kind/final/intermediate consistency: the inverse
        // of classify_csi / classify_escape for the forms
        // each kind can actually take. Ambiguous finals
        // (rect $t vs window t, cursor-style SP q vs
        // XTVERSION >q, DECTST y whose params are not
        // recorded) resolve fail-closed.
        let shape_ok = match self.kind {
            SequenceKind::Text
            | SequenceKind::InvalidBytes
            | SequenceKind::Control
            | SequenceKind::Title
            | SequenceKind::WorkingDirectory
            | SequenceKind::Hyperlink
            | SequenceKind::Clipboard
            | SequenceKind::ShellIntegration
            | SequenceKind::Color
            | SequenceKind::Notification
            | SequenceKind::OscOther
            | SequenceKind::Dcs
            | SequenceKind::Apc
            | SequenceKind::StringOther => fin.is_none() && plain,
            SequenceKind::Sgr => {
                if self.osc_command == Some(66) {
                    fin.is_none() && plain
                } else {
                    fin == Some(b'm') && plain
                }
            }
            SequenceKind::Cursor => {
                (plain
                    && matches!(
                        fin,
                        Some(
                            b'A' | b'B'
                                | b'C'
                                | b'D'
                                | b'E'
                                | b'F'
                                | b'G'
                                | b'H'
                                | b'f'
                                | b'`'
                                | b'a'
                                | b'd'
                                | b'e'
                                | b'I'
                                | b'Z'
                        )
                    ))
                    || (inter == b" " && fin == Some(b'q') && self.private_marker.is_none())
            }
            SequenceKind::Edit => {
                (plain
                    && matches!(
                        fin,
                        Some(
                            b'J' | b'K'
                                | b'L'
                                | b'M'
                                | b'P'
                                | b'X'
                                | b'@'
                                | b'S'
                                | b'T'
                                | b'b'
                                | b'g'
                        )
                    ))
                    || (inter.is_empty() && fin == Some(b'u') && self.private_marker.is_none())
                    || (inter.is_empty()
                        && matches!(fin, Some(b's' | b'r'))
                        && self.private_marker != Some(b'?'))
                    || (inter == b"$"
                        && matches!(fin, Some(b'x' | b'v' | b'z' | b'{' | b't'))
                        && self.private_marker.is_none())
            }
            SequenceKind::Mode => {
                if self.osc_command == Some(9) {
                    fin.is_none() && plain
                } else {
                    (inter.is_empty() && matches!(fin, Some(b'h' | b'l')))
                        || (inter.is_empty() && fin == Some(b'm') && self.private_marker.is_some())
                        || (inter.is_empty()
                            && matches!(fin, Some(b's' | b'r'))
                            && self.private_marker == Some(b'?'))
                        || (inter.is_empty()
                            && fin == Some(b'u')
                            && matches!(self.private_marker, Some(b'>' | b'=' | b'<')))
                        || (inter == b"#"
                            && matches!(fin, Some(b'{' | b'}' | b'p' | b'q'))
                            && self.private_marker.is_none())
                        || (inter == b"\""
                            && matches!(fin, Some(b'q' | b'p'))
                            && self.private_marker.is_none())
                        || (inter == b"*" && fin == Some(b'x') && self.private_marker.is_none())
                }
            }
            SequenceKind::Charset => {
                self.private_marker.is_none()
                    && fin.is_some_and(|f| (0x30..=0x7E).contains(&f))
                    && classify_escape(inter, fin.unwrap_or(0)) == SequenceKind::Charset
            }
            SequenceKind::EscapeOther => {
                fin.is_some_and(|f| (0x30..=0x7E).contains(&f))
                    && fin != Some(b'y')
                    && (classify_escape(inter, fin.unwrap_or(0)) == SequenceKind::EscapeOther
                        && classify_csi(self.private_marker, &[], inter, fin.unwrap_or(0))
                            == SequenceKind::EscapeOther)
            }
            SequenceKind::Query => {
                if self.osc_command.is_some() {
                    fin.is_none() && plain
                } else {
                    (fin.is_none() && plain)
                        || (inter.is_empty() && fin == Some(b'Z') && self.private_marker.is_none())
                        || fin.is_some_and(|f| {
                            classify_csi(self.private_marker, &[], inter, f) == SequenceKind::Query
                        })
                }
            }
            SequenceKind::Window => {
                self.osc_command.is_none() && inter.is_empty() && fin == Some(b't')
            }
            SequenceKind::HostCommand => {
                if self.osc_command.is_some() {
                    fin.is_none() && plain
                } else {
                    (inter.is_empty() && fin == Some(b'c') && self.private_marker.is_none())
                        || (inter.is_empty() && fin == Some(b'y'))
                        || fin.is_some_and(|f| {
                            classify_csi(self.private_marker, &[], inter, f)
                                == SequenceKind::HostCommand
                        })
                }
            }
            SequenceKind::Malformed => false,
        };
        if !shape_ok {
            return Risk::Malformed;
        }
        // OSC sub-form consistency (proof15): the tag the
        // scanner recorded must be the one this kind +
        // command pair is emitted with. A notification
        // record relabelled WorkingDirectory still carries
        // "notification", not "cwd", so it is Malformed
        // instead of downgrading to Stateful; likewise
        // colour query vs set and 1337 sub-commands.
        let subform_ok = match (self.kind, self.osc_command) {
            (SequenceKind::WorkingDirectory, Some(9 | 1337)) => self.osc_subform == Some("cwd"),
            (SequenceKind::Mode, Some(9)) => self.osc_subform == Some("progress"),
            (SequenceKind::Notification, Some(9)) => self.osc_subform == Some("notification"),
            (SequenceKind::Color, Some(4 | 5 | 10..=19 | 21 | 22)) => {
                self.osc_subform == Some("set")
            }
            (SequenceKind::Query, Some(4 | 5 | 10..=19 | 21 | 22 | 50 | 1337)) => {
                self.osc_subform == Some("query")
            }
            (SequenceKind::HostCommand, Some(50)) => self.osc_subform == Some("set"),
            (SequenceKind::HostCommand, Some(1337)) => self.osc_subform == Some("host"),
            (SequenceKind::Clipboard, Some(1337)) => self.osc_subform == Some("clipboard"),
            _ => self.osc_subform.is_none(),
        };
        if !subform_ok {
            return Risk::Malformed;
        }
        kind_risk(self.kind)
    }

    /// Parsed CSI parameters, saturating at [`MAX_PARAM_VALUE`].
    /// Empty parameters (`CSI ;5H`, `CSI m`) yield `None` entries,
    /// matching the "use default" meaning; colon sub-parameters
    /// (`CSI 4:3m` undercurl) are flattened with
    /// [`Sequence::csi_subparams`] available for the SGR reader.
    /// Returns an empty vec for non-CSI sequences. Bounded by the
    /// parameter-byte cap, so at most ~128 entries.
    pub fn csi_params(&self, input: &[u8]) -> Vec<Option<u32>> {
        let raw = self.csi_param_bytes(input);
        if raw.is_empty() {
            return Vec::new();
        }
        raw.split(|&b| b == b';')
            .map(|field| {
                // A field may carry colon sub-parameters; the head
                // is the parameter proper.
                let head = field.split(|&b| b == b':').next().unwrap_or(&[]);
                parse_param(head)
            })
            .collect()
    }

    /// Colon sub-parameters of the `index`-th CSI parameter
    /// (`4:3` → `[Some(3)]`, `38:2::255:0:0` → `[Some(2), None,
    /// Some(255), …]`). Empty when the parameter has none.
    pub fn csi_subparams(&self, input: &[u8], index: usize) -> Vec<Option<u32>> {
        let raw = self.csi_param_bytes(input);
        let Some(field) = raw.split(|&b| b == b';').nth(index) else {
            return Vec::new();
        };
        let mut parts = field.split(|&b| b == b':');
        let _ = parts.next();
        parts.map(parse_param).collect()
    }

    fn csi_param_bytes(&self, input: &[u8]) -> Vec<u8> {
        // The accessors share risk()'s forged-shape
        // validation (proof25): a record whose kind/final/
        // marker/intermediates disagree is malformed and
        // hands out no parameters or payload.
        if self.risk() == Risk::Malformed {
            return Vec::new();
        }
        // Only CSI kinds have CSI parameters; a forged Text
        // record pointing at CSI bytes gets none (proof 12).
        if !matches!(
            self.kind,
            SequenceKind::Sgr
                | SequenceKind::Cursor
                | SequenceKind::Edit
                | SequenceKind::Mode
                | SequenceKind::Query
                | SequenceKind::Window
                | SequenceKind::HostCommand
                | SequenceKind::EscapeOther
        ) {
            return Vec::new();
        }
        let bytes = self.bytes(input);
        // A forged span past the scanner's CSI caps gets no
        // parameters: collecting them allocated one entry
        // per field of an unbounded span (proof 13).
        if bytes.len() > MAX_CSI_PARAM_BYTES + 64 {
            return Vec::new();
        }
        // Skip DEL padding after ESC (scanner agreement).
        let body: &[u8] = if bytes.first() == Some(&ESC) {
            let mut rest = &bytes[1..];
            while rest.first() == Some(&0x7F) {
                rest = &rest[1..];
            }
            if rest.first() == Some(&b'[') {
                &rest[1..]
            } else {
                return Vec::new();
            }
        } else if bytes.first() == Some(&0x9B) {
            &bytes[1..]
        } else {
            return Vec::new();
        };
        // Final byte must be present and agree with the record.
        let Some(&final_byte) = body.last() else {
            return Vec::new();
        };
        if self.truncated
            || !(0x40..=0x7E).contains(&final_byte)
            || self.final_byte != Some(final_byte)
        {
            return Vec::new();
        }
        // DEL is padding inside CSI (both scanners agree).
        let filtered: Vec<u8> = body[..body.len() - 1]
            .iter()
            .copied()
            .filter(|&b| b != 0x7F)
            .collect();
        let mut start = 0;
        let marker = match filtered.first() {
            Some(&b @ (b'?' | b'>' | b'=' | b'<')) => {
                start = 1;
                Some(b)
            }
            _ => None,
        };
        if marker != self.private_marker {
            return Vec::new();
        }
        let mut end = start;
        while end < filtered.len() && (0x30..=0x3F).contains(&filtered[end]) {
            end += 1;
        }
        // Anything after the params must be intermediates,
        // and they must agree with the record.
        if !filtered[end..].iter().all(|b| (0x20..=0x2F).contains(b))
            || filtered[end..] != self.intermediates[..]
        {
            return Vec::new();
        }
        // Parameter bytes are digits, ';' and ':' only: a
        // second private marker (`CSI 1?2H`) is not an
        // empty/default parameter (proof 14).
        if !filtered[start..end]
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b';' | b':'))
        {
            return Vec::new();
        }
        filtered[start..end].to_vec()
    }

    /// The payload of a string sequence (OSC/DCS/APC/PM/SOS),
    /// without introducer or terminator. Empty for other kinds.
    /// Lossy UTF-8 is the caller's choice; this returns bytes.
    pub fn string_payload<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        if self.risk() == Risk::Malformed {
            return &[];
        }
        let bytes = self.bytes(input);
        if !matches!(
            self.kind,
            SequenceKind::Title
                | SequenceKind::WorkingDirectory
                | SequenceKind::Hyperlink
                | SequenceKind::Clipboard
                | SequenceKind::ShellIntegration
                | SequenceKind::Color
                | SequenceKind::Notification
                | SequenceKind::HostCommand
                | SequenceKind::OscOther
                // proof21: OSC sequences classified Query
                // (colour query), Mode (progress) or Sgr
                // (text size) are string sequences too; their
                // payload read as empty.
                | SequenceKind::Query
                | SequenceKind::Mode
                | SequenceKind::Sgr
                | SequenceKind::Dcs
                | SequenceKind::Apc
                | SequenceKind::StringOther
        ) {
            return &[];
        }
        // The introducer must match the claimed family: a
        // forged Clipboard record over CSI bytes has no
        // payload (proof 12).
        let (esc_intro, c1_intro): (&[u8], &[u8]) = match self.kind {
            SequenceKind::Dcs => (b"P", &[0x90]),
            SequenceKind::Apc => (b"_", &[0x9F]),
            SequenceKind::StringOther => (b"^X", &[0x9E, 0x98]),
            SequenceKind::HostCommand if matches!(self.osc_command, None) => {
                // HostCommand may be CSI/ESC, not a string.
                return &[];
            }
            _ => (b"]", &[0x9D]),
        };
        let mut body: &[u8] = if bytes.first() == Some(&ESC) {
            let mut rest = &bytes[1..];
            while rest.first() == Some(&0x7F) {
                rest = &rest[1..];
            }
            if !rest.is_empty() && esc_intro.contains(&rest[0]) {
                &rest[1..]
            } else {
                return &[];
            }
        } else if !bytes.is_empty() && c1_intro.contains(&bytes[0]) {
            &bytes[1..]
        } else {
            return &[];
        };
        // Strip terminator: BEL, ST (ESC \), or 0x9C.
        if body.last() == Some(&BEL) || body.last() == Some(&0x9C) {
            body = &body[..body.len() - 1];
        } else if body.len() >= 2 && body[body.len() - 2] == ESC && body[body.len() - 1] == b'\\' {
            body = &body[..body.len() - 2];
        }
        if let Some(cmd) = self.osc_command {
            if crate::proof3::split_osc_bytes(body).map(|(v, _)| v) != Some(cmd) {
                return &[];
            }
        }
        body
    }
}

fn parse_param(field: &[u8]) -> Option<u32> {
    if field.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for &b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value
            .saturating_mul(10)
            .saturating_add(u32::from(b - b'0'))
            .min(MAX_PARAM_VALUE);
    }
    Some(value)
}

/// The result of scanning a byte string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub sequences: Vec<Sequence>,
    /// Input was longer than the cap, a sequence cap was hit, or
    /// scanning otherwise stopped early. `bytes_scanned` says how
    /// far it got.
    pub truncated_input: bool,
    pub bytes_scanned: usize,
}

impl ScanReport {
    pub fn count_kind(&self, kind: SequenceKind) -> usize {
        self.sequences.iter().filter(|s| s.kind == kind).count()
    }

    /// Highest risk present, for a one-line policy decision.
    /// A truncated scan reports [`Risk::Malformed`]: what was
    /// not scanned may contain anything, and padding past the
    /// caps must not launder a clipboard query into a clean
    /// gate result (proof round 6).
    pub fn max_risk(&self) -> Risk {
        if self.truncated_input {
            return Risk::Malformed;
        }
        self.sequences
            .iter()
            .map(Sequence::risk)
            .max()
            .unwrap_or(Risk::Benign)
    }

    pub fn has_sensitive(&self) -> bool {
        // Truncated: the unscanned tail may be sensitive;
        // fail closed like `max_risk`.
        self.truncated_input || self.sequences.iter().any(|s| s.risk() == Risk::Sensitive)
    }

    pub fn malformed_count(&self) -> usize {
        self.sequences
            .iter()
            .filter(|s| s.risk() == Risk::Malformed)
            .count()
    }
}

/// Scan with default limits.
pub fn scan(input: &[u8]) -> ScanReport {
    scan_with_limits(input, ScanLimits::default())
}

/// Scan `input` into classified units. Total: any byte string is
/// accepted, the scan always terminates, and memory use is bounded
/// by the limits (one small record per sequence, no payload copies).
pub fn scan_with_limits(input: &[u8], limits: ScanLimits) -> ScanReport {
    let limit = input.len().min(limits.max_input_bytes);
    let mut report = ScanReport {
        sequences: Vec::new(),
        truncated_input: input.len() > limit,
        bytes_scanned: 0,
    };
    let mut i = 0usize;
    while i < limit {
        if report.sequences.len() >= limits.max_sequences {
            report.truncated_input = true;
            break;
        }
        let (seq, next) = scan_one(input, i, limit, &limits);
        // scan_one must always make progress; guard anyway so a
        // future edit cannot turn this into an infinite loop.
        let next = if next <= i { i + 1 } else { next };
        report.sequences.push(seq);
        i = next;
    }
    report.bytes_scanned = i;
    if i < input.len() && report.sequences.len() >= limits.max_sequences {
        report.truncated_input = true;
    }
    report
}

fn seq(kind: SequenceKind, start: usize, end: usize) -> Sequence {
    Sequence {
        kind,
        start,
        end,
        final_byte: None,
        private_marker: None,
        osc_command: None,
        osc_subform: None,
        intermediates: Vec::new(),
        truncated: false,
    }
}

/// Scan one unit starting at `i`; returns it and the next offset.
fn scan_one(input: &[u8], i: usize, limit: usize, limits: &ScanLimits) -> (Sequence, usize) {
    let b = input[i];
    match b {
        ESC => scan_escape(input, i, limit, limits),
        // Single-byte C1 introducers.
        0x9B => scan_csi(input, i, i + 1, limit, limits),
        0x9D => scan_string(input, i, i + 1, limit, limits, StringFamily::Osc),
        0x90 => scan_string(input, i, i + 1, limit, limits, StringFamily::Dcs),
        0x9F => scan_string(input, i, i + 1, limit, limits, StringFamily::Apc),
        0x9E => scan_string(input, i, i + 1, limit, limits, StringFamily::Other),
        0x98 => scan_string(input, i, i + 1, limit, limits, StringFamily::Other),
        // ENQ elicits the answerback string on the input
        // stream: a query, not a benign control.
        0x05 => (seq(SequenceKind::Query, i, i + 1), i + 1),
        // Other C1 controls are single-byte controls.
        0x80..=0x9F => (seq(SequenceKind::Control, i, i + 1), i + 1),
        0x00..=0x1F | 0x7F => (seq(SequenceKind::Control, i, i + 1), i + 1),
        _ => scan_text(input, i, limit),
    }
}

fn scan_text(input: &[u8], i: usize, limit: usize) -> (Sequence, usize) {
    // Consume a run of printable text. Valid UTF-8 multi-byte
    // sequences stay in the run; a byte that cannot start/continue
    // one ends the run and is reported as InvalidBytes so callers
    // can see (and drop) it rather than guess.
    let mut j = i;
    while j < limit {
        let b = input[j];
        if b < 0x20 || b == 0x7F || (0x80..=0x9F).contains(&b) {
            break;
        }
        if b < 0x80 {
            j += 1;
            continue;
        }
        let width = utf8_width(b);
        if width == 0 || j + width > limit || !valid_utf8(&input[j..j + width]) {
            break;
        }
        j += width;
    }
    if j > i {
        return (seq(SequenceKind::Text, i, j), j);
    }
    // One invalid byte (or a truncated multi-byte at the cap).
    (seq(SequenceKind::InvalidBytes, i, i + 1), i + 1)
}

fn utf8_width(lead: u8) -> usize {
    match lead {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

fn valid_utf8(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

fn scan_escape(input: &[u8], i: usize, limit: usize, limits: &ScanLimits) -> (Sequence, usize) {
    // DEL is padding inside an escape (ECMA-48), as the
    // streaming scanner already treated it; the one-shot
    // scanner used to desync into Malformed+Control+Text
    // (proof 12).
    let mut k = i + 1;
    while k < limit && input[k] == 0x7F {
        k += 1;
    }
    if k >= limit {
        let mut s = seq(SequenceKind::Malformed, i, limit);
        s.truncated = true;
        return (s, limit);
    }
    match input[k] {
        b'[' => scan_csi(input, i, k + 1, limit, limits),
        b']' => scan_string(input, i, k + 1, limit, limits, StringFamily::Osc),
        b'P' => scan_string(input, i, k + 1, limit, limits, StringFamily::Dcs),
        b'_' => scan_string(input, i, k + 1, limit, limits, StringFamily::Apc),
        b'^' | b'X' => scan_string(input, i, k + 1, limit, limits, StringFamily::Other),
        0x20..=0x2F => {
            let mut j = k;
            let mut intermediates: Vec<u8> = Vec::new();
            while j < limit && ((0x20..=0x2F).contains(&input[j]) || input[j] == 0x7F) {
                if input[j] != 0x7F && intermediates.len() <= 8 {
                    // Cap the collect at cap+1: a megabyte of
                    // intermediates must not allocate a megabyte
                    // to learn it is oversized (proof 14).
                    intermediates.push(input[j]);
                }
                j += 1;
            }
            if j < limit && (0x30..=0x7E).contains(&input[j]) {
                // Same intermediate cap as vt_stream (8).
                if intermediates.len() > 8 {
                    let mut s = seq(SequenceKind::Malformed, i, j + 1);
                    s.final_byte = Some(input[j]);
                    s.truncated = true;
                    return (s, j + 1);
                }
                let kind = classify_escape(&intermediates, input[j]);
                let mut s = seq(kind, i, j + 1);
                s.final_byte = Some(input[j]);
                s.intermediates = intermediates;
                (s, j + 1)
            } else {
                let mut s = seq(SequenceKind::Malformed, i, j.min(limit));
                s.truncated = true;
                (s, j.min(limit).max(i + 1))
            }
        }
        0x30..=0x7E => {
            let mut s = seq(classify_escape(&[], input[k]), i, k + 1);
            s.final_byte = Some(input[k]);
            (s, k + 1)
        }
        _ => {
            let mut s = seq(SequenceKind::Malformed, i, i + 1);
            s.truncated = true;
            (s, i + 1)
        }
    }
}

fn scan_csi(
    input: &[u8],
    start: usize,
    mut j: usize,
    limit: usize,
    limits: &ScanLimits,
) -> (Sequence, usize) {
    // DEL padding may precede the private marker too.
    while j < limit && input[j] == 0x7F {
        j += 1;
    }
    let param_start = j;
    let mut private_marker = None;
    if j < limit && matches!(input[j], b'?' | b'>' | b'=' | b'<') {
        private_marker = Some(input[j]);
        j += 1;
    }
    let mut oversized = false;
    let mut param_bytes = 0usize;
    while j < limit && ((0x30..=0x3F).contains(&input[j]) || input[j] == 0x7F) {
        if input[j] != 0x7F {
            param_bytes += 1;
            if param_bytes > limits.max_csi_param_bytes {
                oversized = true;
            }
            // A private-marker byte after the first position
            // is malformed however far into the run it sits
            // (the params collect below is capped).
            if matches!(input[j], b'?' | b'>' | b'=' | b'<') {
                oversized = true;
            }
        }
        j += 1;
    }
    // Intermediate bytes 0x20-0x2F, DEL padding ignored, same
    // cap (8) as vt_stream; past it the sequence is
    // malformed/truncated but still consumed to its final.
    let intermediate_start = j;
    let mut intermediates: Vec<u8> = Vec::new();
    while j < limit && ((0x20..=0x2F).contains(&input[j]) || input[j] == 0x7F) {
        if input[j] != 0x7F {
            if intermediates.len() <= 8 {
                intermediates.push(input[j]);
            }
            if intermediates.len() > 8 {
                oversized = true;
            }
        }
        j += 1;
    }
    if j < limit && (0x40..=0x7E).contains(&input[j]) {
        let final_byte = input[j];
        // Params are only consulted for the DECTST first
        // field; cap the collect so a huge param run does
        // not allocate proportionally (proof 14).
        let params: Vec<u8> = input
            [param_start + usize::from(private_marker.is_some())..intermediate_start]
            .iter()
            .copied()
            .filter(|&b| b != 0x7F)
            .take(64)
            .collect();
        let kind = classify_csi(private_marker, &params, &intermediates, final_byte);
        let mut s = seq(kind, start, j + 1);
        s.final_byte = Some(final_byte);
        s.private_marker = private_marker;
        s.intermediates = intermediates;
        s.truncated = oversized;
        if oversized {
            s.kind = SequenceKind::Malformed;
        }
        (s, j + 1)
    } else {
        // Unterminated, or aborted by CAN/SUB/ESC/control. Consume
        // up to (not including) the aborting byte when there is
        // one, so it is scanned as its own unit.
        let end = j.min(limit).max(start + 1);
        let mut s = seq(SequenceKind::Malformed, start, end);
        s.private_marker = private_marker;
        s.truncated = true;
        (s, end)
    }
}

/// Classify a non-CSI/string escape by intermediates +
/// final. Shared with `vt_stream` so the scanners agree:
/// charset designation intermediates, and RIS (`ESC c`,
/// full reset) as a host command.
pub(crate) fn classify_escape(intermediates: &[u8], final_byte: u8) -> SequenceKind {
    if intermediates.is_empty() && final_byte == b'c' {
        return SequenceKind::HostCommand; // RIS full reset
    }
    if intermediates.is_empty() && final_byte == b'Z' {
        // DECID: elicits a DA response on the input stream.
        return SequenceKind::Query;
    }
    if matches!(
        intermediates.first(),
        Some(b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/')
    ) {
        SequenceKind::Charset
    } else {
        SequenceKind::EscapeOther
    }
}

/// Classify a completed CSI. Shared with `vt_stream` (which
/// delegates here) so one-shot and streaming verdicts cannot
/// diverge. `params` excludes the private marker.
///
/// Final byte alone is not enough (proof round 4): the
/// intermediate bytes distinguish rectangular edits
/// (`CSI … $ x`) from queries (`CSI … $ w` DECRQPSR) and
/// host actions (`CSI Pid * z` DEC macro invocation —
/// stored input; `CSI Ps i` media copy/printer) that a
/// final-byte table filed as EscapeOther/stateful and the
/// replay sanitiser kept.
pub(crate) fn classify_csi(
    private: Option<u8>,
    params: &[u8],
    intermediates: &[u8],
    final_byte: u8,
) -> SequenceKind {
    // Parameter bytes are digits/';'/':' only (private
    // marker already stripped): a second marker is
    // malformed, not a default parameter (proof 14).
    if !params
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b';' | b':'))
    {
        return SequenceKind::Malformed;
    }
    // Queries first: several share finals with benign
    // operations and the distinction is exactly the
    // response-injection risk.
    match (private, intermediates, final_byte) {
        // DA1/DA2/DA3, DSR / DEC private DSR, CPR response.
        (_, _, b'c') | (_, _, b'n') | (_, _, b'R') => return SequenceKind::Query,
        // DECRQM ($p), DECRPM response ($r), DECRQPSR ($w),
        // DECRQTSR ($u).
        (_, [b'$'], b'p' | b'r' | b'w' | b'u') => return SequenceKind::Query,
        // DECRQDE ("v) and its report form ("w).
        (_, [b'"'], b'v' | b'w') => return SequenceKind::Query,
        // DECRQUPSS (&u), locator report (&w).
        (_, [b'&'], b'u' | b'w') => return SequenceKind::Query,
        // DECRQLP locator request ('|), DECRQCRA checksum (*y).
        (_, [b'\''], b'|') => return SequenceKind::Query,
        (_, [b'*'], b'y') => return SequenceKind::Query,
        // XTVERSION (CSI > q), kitty keyboard query (CSI ? u).
        (Some(b'>'), [], b'q') => return SequenceKind::Query,
        (Some(b'?'), _, b'u') => return SequenceKind::Query,
        // Kitty keyboard push/set/pop (CSI >/= /< … u) is mode
        // state, not the benign edit plain CSI u is.
        (Some(b'>' | b'=' | b'<'), _, b'u') => return SequenceKind::Mode,
        // DECREQTPARM (CSI Ps x with no intermediate; the
        // $ x / * x forms below are rect fill / DECSACE).
        (_, [], b'x') => return SequenceKind::Query,
        _ => {}
    }
    // Host actions: reach outside the pane or replay stored
    // input. Never benign, never merely stateful.
    match (intermediates, final_byte) {
        // Media copy / printer control (CSI Ps i, CSI ? Ps i).
        ([], b'i') => return SequenceKind::HostCommand,
        // DECINVM macro invocation (CSI Pid * z).
        ([b'*'], b'z') => return SequenceKind::HostCommand,
        // Locator enable / filter rectangle (CSI … ' z / ' {).
        ([b'\''], b'z' | b'{') => return SequenceKind::HostCommand,
        _ => {}
    }
    // DECTST confidence test: CSI 2 ; Ps y. A self-test
    // request from program output must not silently loop
    // back a port (leap19::dec_tst policy gate).
    if intermediates.is_empty() && final_byte == b'y' {
        let first = params.split(|&b| b == b';').next().unwrap_or(&[]);
        // Numeric, not byte-exact: 02 / 002 is the same
        // self-test to a terminal parsing parameters, so
        // the leading-zero spelling must not demote it to
        // replayable EscapeOther (proof24).
        let dectst = !first.is_empty()
            && first.iter().all(|b| b.is_ascii_digit())
            && first.iter().fold(0u32, |acc, b| {
                acc.saturating_mul(10).saturating_add(u32::from(b - b'0'))
            }) == 2;
        if dectst {
            return SequenceKind::HostCommand;
        }
    }
    match (intermediates, final_byte) {
        // Rectangular area ops: DECFRA ($x), DECCRA ($v),
        // DECERA ($z), DECSERA (${), DECRARA ($t).
        ([b'$'], b'x' | b'v' | b'z' | b'{' | b't') => return SequenceKind::Edit,
        // xterm stacks: XTPUSHSGR/XTPOPSGR (#{ / #}), colour
        // stack push/pop (#p / #q). (#R report is Query above.)
        ([b'#'], b'{' | b'}' | b'p' | b'q') => return SequenceKind::Mode,
        // DECSCA protection ("q), DECSCL conformance ("p),
        // DECSACE attribute extent (*x).
        ([b'"'], b'q' | b'p') => return SequenceKind::Mode,
        ([b'*'], b'x') => return SequenceKind::Mode,
        // DECSCUSR cursor style (CSI Ps SP q), DECSTR soft
        // reset (CSI ! p).
        ([b' '], b'q') => return SequenceKind::Cursor,
        ([b'!'], b'p') => return SequenceKind::EscapeOther,
        _ => {}
    }
    // Final-byte table is for plain CSI only (proof23):
    // a private marker or intermediate makes it a
    // different function (?A is not CUU, $m is not SGR),
    // and unnamed forms are EscapeOther, never Benign.
    let plain = private.is_none() && intermediates.is_empty();
    match final_byte {
        b'm' if plain => SequenceKind::Sgr,
        b'm' if private.is_some() && intermediates.is_empty() => SequenceKind::Mode,
        b'A' | b'B' | b'C' | b'D' | b'E' | b'F' | b'G' | b'H' | b'f' | b'`' | b'a' | b'd'
        | b'e' | b'I' | b'Z'
            if plain =>
        {
            SequenceKind::Cursor
        }
        b'J' | b'K' | b'L' | b'M' | b'P' | b'X' | b'@' | b'S' | b'T' | b'b' | b'u' | b'g'
            if plain =>
        {
            SequenceKind::Edit
        }
        b'h' | b'l' if intermediates.is_empty() => SequenceKind::Mode,
        // DEC save/restore modes (CSI ? Pm s/r) are mode
        // state, not the benign SCOSC/DECSTBM the ANSI
        // finals are (proof 13).
        b's' | b'r' if private == Some(b'?') && intermediates.is_empty() => SequenceKind::Mode,
        b's' | b'r' if plain => SequenceKind::Edit,
        b't' if plain => SequenceKind::Window,
        _ => SequenceKind::EscapeOther,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringFamily {
    Osc,
    Dcs,
    Apc,
    Other,
}

fn scan_string(
    input: &[u8],
    start: usize,
    payload_start: usize,
    limit: usize,
    limits: &ScanLimits,
    family: StringFamily,
) -> (Sequence, usize) {
    let mut j = payload_start;
    let mut oversized = false;
    let mut terminated = false;
    while j < limit {
        let b = input[j];
        if b == BEL && family == StringFamily::Osc {
            j += 1;
            terminated = true;
            break;
        }
        if b == 0x9C {
            j += 1;
            terminated = true;
            break;
        }
        if b == ESC {
            if j + 1 < limit && input[j + 1] == b'\\' {
                j += 2;
                terminated = true;
            }
            // Any other ESC aborts the string; leave it for the
            // next scan so the following sequence is not eaten.
            break;
        }
        if b == CAN || b == SUB {
            break;
        }
        j += 1;
        if j - payload_start > limits.max_string_bytes {
            oversized = true;
            // Continue to the terminator (bounded by `limit`) so
            // resync lands after the string, not inside it.
        }
    }
    let end = j.min(limit).max(start + 1);
    let payload = &input[payload_start.min(end)..end];
    let (kind, osc_command, osc_subform) = match family {
        StringFamily::Osc => classify_osc(payload),
        StringFamily::Dcs => (SequenceKind::Dcs, None, None),
        StringFamily::Apc => (SequenceKind::Apc, None, None),
        StringFamily::Other => (SequenceKind::StringOther, None, None),
    };
    let mut s = seq(kind, start, end);
    s.osc_command = osc_command;
    s.osc_subform = osc_subform;
    s.truncated = oversized || !terminated;
    if s.truncated {
        // Keep the family kind for OSC so a truncated clipboard
        // write is still recognisable as one; risk() already
        // reports Malformed for truncated sequences.
        if family != StringFamily::Osc {
            s.kind = SequenceKind::Malformed;
        }
    }
    (s, end)
}

/// Classify an OSC payload. Shared with `vt_stream`.
/// `payload` excludes the terminator (the one-shot scanner
/// strips it before calling; see below).
///
/// Every number this crate has an acting parser or policy
/// for is named explicitly (proof round 4): the leap-era
/// families (5522 clipboard, 1337 host commands, 21
/// colours, 66 text sizing, 3008 context, legacy
/// 3/20/50/51) previously fell into OscOther, which the
/// risk table called merely stateful — so the default
/// replay sanitiser kept clipboard writes and focus
/// steals. Unknown numbers stay OscOther, whose risk is
/// now Sensitive.
pub(crate) fn classify_osc_payload(
    payload: &[u8],
) -> (SequenceKind, Option<u32>, Option<&'static str>) {
    // One grammar with the streaming classifier and the
    // acting parsers (proof rounds 2–3): leading zeros are
    // part of the number however many there are — a digit
    // cap here reclassified `OSC 0000052` as a colour
    // sequence and let a clipboard write through the replay
    // sanitiser — and the digits must be delimited.
    let Some((value, rest)) = crate::proof3::split_osc_bytes(payload) else {
        return (SequenceKind::OscOther, None, None);
    };
    // Colour query form: a `?` spec field (`10;?`,
    // `4;1;?`, `4;1;rgb:…;2;?`) elicits a response.
    let colour_query = rest == b"?" || rest.split(|&b| b == b';').any(|f| f == b"?");
    let (kind, subform) = match value {
        0 | 1 | 2 => (SequenceKind::Title, None),
        // Legacy default-deny host state (leap20): X
        // property, background pixmap path, Emacs payload.
        3 | 20 | 51 => (SequenceKind::HostCommand, None),
        6 => (SequenceKind::Color, None), // iTerm2 tab colour
        7 => (SequenceKind::WorkingDirectory, None),
        8 => (SequenceKind::Hyperlink, None),
        9 => {
            // OSC 9;9;<cwd> is ConEmu cwd, OSC 9;4;… is
            // taskbar progress; bare OSC 9;<text> is an
            // iTerm2-style notification.
            if crate::proof3::rest_is_subcommand(rest, 9) {
                (SequenceKind::WorkingDirectory, Some("cwd"))
            } else if crate::proof3::rest_is_subcommand(rest, 4) {
                (SequenceKind::Mode, Some("progress"))
            } else {
                (SequenceKind::Notification, Some("notification"))
            }
        }
        21 => {
            // kitty colour set/query batch: `key=?` queries.
            if rest.split(|&b| b == b';').any(|f| f.ends_with(b"=?")) {
                (SequenceKind::Query, Some("query"))
            } else {
                (SequenceKind::Color, Some("set"))
            }
        }
        22 => {
            if rest == b"?" {
                (SequenceKind::Query, Some("query"))
            } else {
                // pointer shape: appearance state
                (SequenceKind::Color, Some("set"))
            }
        }
        50 => {
            if rest == b"?" {
                (SequenceKind::Query, Some("query")) // font query
            } else {
                (SequenceKind::HostCommand, Some("set")) // font set / menu
            }
        }
        52 | 5522 => (SequenceKind::Clipboard, None),
        // kitty text sizing: presentation, sized text rides
        // inside the sequence and must survive replay.
        66 => (SequenceKind::Sgr, None),
        99 | 777 => (SequenceKind::Notification, None),
        133 | 633 | 3008 => (SequenceKind::ShellIntegration, None),
        1337 => classify_osc1337(rest),
        4 | 5 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 => {
            if colour_query {
                (SequenceKind::Query, Some("query"))
            } else {
                (SequenceKind::Color, Some("set"))
            }
        }
        104 | 105 | 106 | 110 | 111 | 112 | 113 | 114 | 115 | 116 | 117 | 118 | 119 => {
            (SequenceKind::Color, None)
        }
        _ => (SequenceKind::OscOther, None),
    };
    (kind, Some(value), subform)
}

/// OSC 1337 sub-commands (leap18::iterm2_host, image_plan,
/// shell_integration). The sub-command decides: copy
/// capture is clipboard access, `File=` can download,
/// focus/profile/scrollback/attention/user-var are host
/// actions, and an unrecognised sub-command is a host
/// command we have not reviewed — never stateful-by-default.
fn classify_osc1337(rest: &[u8]) -> (SequenceKind, Option<&'static str>) {
    let token_end = rest
        .iter()
        .position(|&b| b == b'=' || b == b';' || b == b':')
        .unwrap_or(rest.len());
    match &rest[..token_end] {
        b"CurrentDir" | b"RemoteHost" => (SequenceKind::WorkingDirectory, Some("cwd")),
        b"CopyToClipboard" | b"EndCopy" => (SequenceKind::Clipboard, Some("clipboard")),
        b"ReportCellSize" => (SequenceKind::Query, Some("query")),
        _ => (SequenceKind::HostCommand, Some("host")),
    }
}

fn classify_osc(payload: &[u8]) -> (SequenceKind, Option<u32>, Option<&'static str>) {
    // Payload here still carries its terminator; strip it so
    // exact-match checks (OSC 9;9, `10;?`) are not
    // terminator-sensitive.
    let payload: &[u8] = if payload.last() == Some(&BEL) || payload.last() == Some(&0x9C) {
        &payload[..payload.len() - 1]
    } else if payload.len() >= 2
        && payload[payload.len() - 2] == ESC
        && payload[payload.len() - 1] == b'\\'
    {
        &payload[..payload.len() - 2]
    } else {
        payload
    };
    classify_osc_payload(payload)
}

/// One SGR attribute, decoded. Unknown codes are preserved as
/// [`SgrAttribute::Unknown`] rather than dropped, so a re-encoder
/// or an auditor sees exactly what was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SgrAttribute {
    Reset,
    Bold,
    Dim,
    Italic,
    Underline,
    /// `4:0`–`4:5`: none, straight, double, curly, dotted, dashed.
    UnderlineStyle(u32),
    Blink,
    Reverse,
    Hidden,
    Strikethrough,
    /// `22` clears bold+dim, `23` italic, `24` underline, …
    Clear(u32),
    Foreground(ColorSpec),
    Background(ColorSpec),
    UnderlineColor(ColorSpec),
    /// Default foreground/background (`39`/`49`).
    DefaultForeground,
    DefaultBackground,
    /// Default underline colour (`59`).
    DefaultUnderlineColor,
    Framed,
    Encircled,
    Overlined,
    /// Superscript/subscript (`73`/`74`, kitty/mintty).
    Superscript,
    Subscript,
    Unknown(u32),
}

/// An SGR colour operand: palette index or 24-bit RGB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorSpec {
    Ansi(u8),
    Indexed(u8),
    Rgb(u8, u8, u8),
}

/// Decode the attributes of an SGR sequence (`CSI … m`). Handles
/// both semicolon form (`38;2;R;G;B`, `38;5;N`) and colon form
/// (`38:2::R:G:B`, `4:3`). An empty parameter list is a reset, per
/// ECMA-48. Bounded: at most one attribute per parameter.
pub fn parse_sgr(input: &[u8], sequence: &Sequence) -> Vec<SgrAttribute> {
    if sequence.kind != SequenceKind::Sgr
        || sequence.private_marker.is_some()
        || sequence.truncated
        || sequence.osc_command.is_some()
        || sequence.final_byte != Some(b'm')
        || !sequence.intermediates.is_empty()
        || sequence.end.saturating_sub(sequence.start) > MAX_CSI_PARAM_BYTES + 64
    {
        return Vec::new();
    }
    // Verify the bytes really are a plain CSI ... m: a forged
    // Sgr record over other bytes is not a reset (proof 12).
    let bytes = sequence.bytes(input);
    let body: &[u8] = if bytes.first() == Some(&ESC) {
        let mut rest = &bytes[1..];
        while rest.first() == Some(&0x7F) {
            rest = &rest[1..];
        }
        if rest.first() == Some(&b'[') {
            &rest[1..]
        } else {
            return Vec::new();
        }
    } else if bytes.first() == Some(&0x9B) {
        &bytes[1..]
    } else {
        return Vec::new();
    };
    if body.last() != Some(&b'm')
        || !body[..body.len() - 1]
            .iter()
            .all(|&b| b.is_ascii_digit() || matches!(b, b';' | b':') || b == 0x7F)
    {
        return Vec::new();
    }
    let params = sequence.csi_params(input);
    if params.is_empty() {
        // Only a genuinely empty parameter list (`CSI m`)
        // is a reset; empty because the span was refused
        // (oversized/forged) is not (proof 14).
        if body.iter().all(|&b| b == 0x7F || b == b'm') {
            return vec![SgrAttribute::Reset];
        }
        return Vec::new();
    }
    let mut out = Vec::with_capacity(params.len());
    let mut i = 0usize;
    while i < params.len() {
        let code = params[i].unwrap_or(0);
        let subs = sequence.csi_subparams(input, i);
        // Colon sub-parameters belong to underline style and
        // extended colours only; elsewhere malformed.
        if !subs.is_empty() && !matches!(code, 4 | 38 | 48 | 58) {
            out.push(SgrAttribute::Unknown(code));
            i += 1;
            continue;
        }
        if params[i].is_none() && !subs.is_empty() {
            out.push(SgrAttribute::Unknown(0));
            i += 1;
            continue;
        }
        if matches!(code, 38 | 48 | 58) {
            if !subs.is_empty() {
                match color_from_subparams(&subs) {
                    Some(color) => out.push(color_attribute(code, color)),
                    None => out.push(SgrAttribute::Unknown(code)),
                }
                i += 1;
                continue;
            }
            let operands = &params[i + 1..];
            let (color, consumed) = color_from_semicolon(operands);
            // Operand fields carrying colon sub-parameters
            // are not semicolon operands (proof23): 38;5:9;196
            // discarded :9 and read 196 as the index, where
            // sgr_state refuses the form whole.
            let operand_has_subs =
                (0..consumed).any(|k| !sequence.csi_subparams(input, i + 1 + k).is_empty());
            let color = if operand_has_subs { None } else { color };
            match color {
                Some(color) => out.push(color_attribute(code, color)),
                None => out.push(SgrAttribute::Unknown(code)),
            }
            i += 1 + consumed;
            continue;
        }
        if code == 4 && !subs.is_empty() {
            match subs.as_slice() {
                [Some(style)] if *style <= 5 => out.push(SgrAttribute::UnderlineStyle(*style)),
                _ => out.push(SgrAttribute::Unknown(4)),
            }
            i += 1;
            continue;
        }
        out.push(match code {
            0 => SgrAttribute::Reset,
            1 => SgrAttribute::Bold,
            2 => SgrAttribute::Dim,
            3 => SgrAttribute::Italic,
            4 => SgrAttribute::Underline,
            5 | 6 => SgrAttribute::Blink,
            7 => SgrAttribute::Reverse,
            8 => SgrAttribute::Hidden,
            9 => SgrAttribute::Strikethrough,
            21 => SgrAttribute::UnderlineStyle(2),
            22 | 23 | 24 | 25 | 27 | 28 | 29 | 55 | 75 => SgrAttribute::Clear(code),
            30..=37 => SgrAttribute::Foreground(ColorSpec::Ansi((code - 30) as u8)),
            39 => SgrAttribute::DefaultForeground,
            40..=47 => SgrAttribute::Background(ColorSpec::Ansi((code - 40) as u8)),
            49 => SgrAttribute::DefaultBackground,
            51 => SgrAttribute::Framed,
            52 => SgrAttribute::Encircled,
            53 => SgrAttribute::Overlined,
            59 => SgrAttribute::DefaultUnderlineColor,
            73 => SgrAttribute::Superscript,
            74 => SgrAttribute::Subscript,
            90..=97 => SgrAttribute::Foreground(ColorSpec::Ansi((code - 90 + 8) as u8)),
            100..=107 => SgrAttribute::Background(ColorSpec::Ansi((code - 100 + 8) as u8)),
            other => SgrAttribute::Unknown(other),
        });
        i += 1;
    }
    out
}

/// Colon-form colour operands: exact arity, components
/// 0..=255, colour-space slot empty or 0. Out-of-range is
/// refused, never clamped (proof 12).
fn color_from_subparams(subs: &[Option<u32>]) -> Option<ColorSpec> {
    let byte = |v: Option<u32>| -> Option<u8> {
        match v {
            Some(n) if n <= 255 => Some(n as u8),
            _ => None,
        }
    };
    match subs {
        [Some(5), n] => Some(ColorSpec::Indexed(byte(*n)?)),
        [Some(2), r, g, b] => Some(ColorSpec::Rgb(byte(*r)?, byte(*g)?, byte(*b)?)),
        [Some(2), space, r, g, b] if matches!(space, None | Some(0)) => {
            Some(ColorSpec::Rgb(byte(*r)?, byte(*g)?, byte(*b)?))
        }
        _ => None,
    }
}

/// Semicolon-form colour operands. Returns the colour (if
/// exact and in range) and how many operand params to
/// consume either way, so a refused colour does not
/// desynchronise the rest of the sequence.
fn color_from_semicolon(operands: &[Option<u32>]) -> (Option<ColorSpec>, usize) {
    let byte = |v: Option<u32>| -> Option<u8> {
        match v {
            Some(n) if n <= 255 => Some(n as u8),
            _ => None,
        }
    };
    match operands.first().copied().flatten() {
        Some(5) => {
            let consumed = operands.len().min(2);
            let color = operands
                .get(1)
                .copied()
                .and_then(byte)
                .map(ColorSpec::Indexed);
            (color, consumed)
        }
        Some(2) => {
            // No colour-space slot in semicolon form: an empty
            // second operand is the colon grammar misplaced;
            // consume its five operands as one refused colour.
            if operands.get(1).copied().flatten().is_none() && operands.len() > 1 {
                return (None, operands.len().min(5));
            }
            let consumed = operands.len().min(4);
            let color = (|| {
                Some(ColorSpec::Rgb(
                    byte(operands.get(1).copied().flatten())?,
                    byte(operands.get(2).copied().flatten())?,
                    byte(operands.get(3).copied().flatten())?,
                ))
            })();
            (color, consumed)
        }
        Some(_) => (None, operands.len().min(1)),
        // Empty first operand (38;;5): consume the
        // colour-shaped remains too, or the 5 resyncs as
        // Blink (proof23).
        None => {
            let consumed = match operands.get(1).copied().flatten() {
                Some(5) => operands.len().min(3),
                Some(2) => operands.len().min(5),
                _ => operands.len().min(1),
            };
            (None, consumed)
        }
    }
}

fn color_attribute(code: u32, color: ColorSpec) -> SgrAttribute {
    match code {
        48 => SgrAttribute::Background(color),
        58 => SgrAttribute::UnderlineColor(color),
        _ => SgrAttribute::Foreground(color),
    }
}

/// DEC private modes a caller commonly needs to name in UI or
/// policy text. Unknown modes keep their number.
pub fn dec_private_mode_name(mode: u32) -> Option<&'static str> {
    Some(match mode {
        1 => "application cursor keys",
        6 => "origin mode",
        7 => "autowrap",
        12 => "cursor blinking",
        25 => "cursor visible",
        47 | 1047 | 1049 => "alternate screen",
        1000 => "mouse reporting (normal)",
        1002 => "mouse reporting (button-event)",
        1003 => "mouse reporting (any-event)",
        1004 => "focus reporting",
        1006 => "SGR mouse encoding",
        1048 => "save/restore cursor",
        2004 => "bracketed paste",
        2026 => "synchronized output",
        2027 => "grapheme clustering",
        2031 => "colour-scheme reporting",
        2048 => "in-band resize reports",
        _ => return None,
    })
}

/// Plain text with every sequence and control removed except the
/// whitespace a transcript needs (`\n`, `\t`; `\r` is dropped so a
/// progress-bar's carriage returns do not resurrect overwritten
/// text as separate lines — callers wanting line discipline should
/// use the grid). Invalid UTF-8 bytes become U+FFFD, one per byte,
/// so corruption is visible rather than silent. Output is bounded
/// by the input cap.
pub fn strip_sequences(input: &[u8]) -> String {
    let report = scan(input);
    let mut out = String::new();
    for sequence in &report.sequences {
        match sequence.kind {
            SequenceKind::Text => {
                out.push_str(&String::from_utf8_lossy(sequence.bytes(input)));
            }
            SequenceKind::InvalidBytes => out.push('\u{FFFD}'),
            SequenceKind::Control => match sequence.bytes(input).first() {
                Some(b'\n') => out.push('\n'),
                Some(b'\t') => out.push('\t'),
                _ => {}
            },
            _ => {}
        }
    }
    out
}

/// Policy for [`sanitize_for_replay`]: which risk levels survive.
/// The default keeps benign + stateful (colours, modes, titles,
/// hyperlinks) and drops sensitive + malformed — the right shape
/// for sharing a recording or transcript that another terminal
/// will replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayPolicy {
    pub max_risk: Risk,
    /// Keep OSC 8 hyperlinks even though they are stateful; a
    /// shared transcript usually wants its links. (URI safety is
    /// `crate::links::is_openable_uri`'s job at click time.)
    pub keep_hyperlinks: bool,
    /// Keep window/icon titles.
    pub keep_titles: bool,
}

impl Default for ReplayPolicy {
    fn default() -> Self {
        ReplayPolicy {
            max_risk: Risk::Stateful,
            keep_hyperlinks: true,
            keep_titles: false,
        }
    }
}

/// Re-emit `input` keeping only sequences the policy allows; text
/// and `\n`/`\t`/`\r` controls always pass, other controls and
/// invalid bytes are dropped. The result is safe to write to a
/// file another terminal may replay: no clipboard access, no
/// queries to inject responses, no window manipulation, no
/// malformed fragments. Bounded by the scan caps.
pub fn sanitize_for_replay(input: &[u8], policy: ReplayPolicy) -> Vec<u8> {
    let report = scan(input);
    let mut out = Vec::with_capacity(input.len().min(MAX_SCAN_BYTES));
    for sequence in &report.sequences {
        let keep = match sequence.kind {
            SequenceKind::Text => true,
            SequenceKind::Control => matches!(
                sequence.bytes(input).first(),
                Some(b'\n') | Some(b'\t') | Some(b'\r')
            ),
            SequenceKind::Hyperlink => policy.keep_hyperlinks && sequence.risk() <= policy.max_risk,
            SequenceKind::Title => policy.keep_titles && sequence.risk() <= policy.max_risk,
            SequenceKind::InvalidBytes | SequenceKind::Malformed => false,
            // Unnamed private-marker CSI (?A) is not a
            // known stateful form; do not replay it
            // (proof23). Named private forms classify as
            // Mode/Query/HostCommand above.
            SequenceKind::EscapeOther => {
                sequence.private_marker.is_none() && sequence.risk() <= policy.max_risk
            }
            _ => sequence.risk() <= policy.max_risk,
        };
        if keep {
            out.extend_from_slice(sequence.bytes(input));
        }
    }
    out
}

/// True when `input` contains a sequence at or above `risk` —
/// the one-call gate for "warn before replaying/pasting this".
pub fn contains_risk_at_least(input: &[u8], risk: Risk) -> bool {
    scan(input).max_risk() >= risk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(input: &[u8]) -> Vec<SequenceKind> {
        scan(input).sequences.iter().map(|s| s.kind).collect()
    }

    #[test]
    fn plain_text_and_controls() {
        assert_eq!(
            kinds(b"hi\nthere\t!"),
            vec![
                SequenceKind::Text,
                SequenceKind::Control,
                SequenceKind::Text,
                SequenceKind::Control,
                SequenceKind::Text,
            ]
        );
        assert_eq!(strip_sequences(b"hi\nthere"), "hi\nthere");
    }

    #[test]
    fn sgr_colours_semicolon_and_colon() {
        let input = b"\x1b[1;38;5;196;48;2;10;20;30mred\x1b[0m";
        let report = scan(input);
        assert_eq!(report.sequences[0].kind, SequenceKind::Sgr);
        assert_eq!(
            parse_sgr(input, &report.sequences[0]),
            vec![
                SgrAttribute::Bold,
                SgrAttribute::Foreground(ColorSpec::Indexed(196)),
                SgrAttribute::Background(ColorSpec::Rgb(10, 20, 30)),
            ]
        );
        let colon = b"\x1b[4:3;58:2::255:0:0m";
        let report = scan(colon);
        assert_eq!(
            parse_sgr(colon, &report.sequences[0]),
            vec![
                SgrAttribute::UnderlineStyle(3),
                SgrAttribute::UnderlineColor(ColorSpec::Rgb(255, 0, 0)),
            ]
        );
        // Empty SGR is a reset; bright colours map to 8..=15.
        let input = b"\x1b[m\x1b[91;103m";
        let report = scan(input);
        assert_eq!(
            parse_sgr(input, &report.sequences[0]),
            vec![SgrAttribute::Reset]
        );
        assert_eq!(
            parse_sgr(input, &report.sequences[1]),
            vec![
                SgrAttribute::Foreground(ColorSpec::Ansi(9)),
                SgrAttribute::Background(ColorSpec::Ansi(11)),
            ]
        );
    }

    #[test]
    fn csi_classification_and_params() {
        let input = b"\x1b[?2004h\x1b[2;5H\x1b[6n\x1b[>4;2m\x1b[14t\x1b[?2026$p";
        let report = scan(input);
        let got: Vec<_> = report.sequences.iter().map(|s| s.kind).collect();
        assert_eq!(
            got,
            vec![
                SequenceKind::Mode,
                SequenceKind::Cursor,
                SequenceKind::Query,
                SequenceKind::Mode, // CSI >4;2m modifyOtherKeys, not SGR
                SequenceKind::Window,
                SequenceKind::Query,
            ]
        );
        assert_eq!(report.sequences[0].private_marker, Some(b'?'));
        assert_eq!(report.sequences[0].csi_params(input), vec![Some(2004)]);
        assert_eq!(
            report.sequences[1].csi_params(input),
            vec![Some(2), Some(5)]
        );
        assert_eq!(dec_private_mode_name(2004), Some("bracketed paste"));
        assert_eq!(dec_private_mode_name(9999), None);
        // Empty parameters stay None (default), values saturate.
        let input = b"\x1b[;999999999H";
        let report = scan(input);
        assert_eq!(
            report.sequences[0].csi_params(input),
            vec![None, Some(MAX_PARAM_VALUE)]
        );
    }

    #[test]
    fn osc_families_and_terminators() {
        let input = b"\x1b]0;title\x07\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\x1b]52;c;aGk=\x07\x1b]133;A\x07\x1b]7;file://host/tmp\x07";
        let report = scan(input);
        let got: Vec<_> = report.sequences.iter().map(|s| s.kind).collect();
        assert_eq!(
            got,
            vec![
                SequenceKind::Title,
                SequenceKind::Hyperlink,
                SequenceKind::Text,
                SequenceKind::Hyperlink,
                SequenceKind::Clipboard,
                SequenceKind::ShellIntegration,
                SequenceKind::WorkingDirectory,
            ]
        );
        assert_eq!(report.sequences[4].osc_command, Some(52));
        assert_eq!(
            report.sequences[0].string_payload(input),
            b"0;title".as_slice()
        );
        assert!(report.has_sensitive());
        // OSC 9;9 is cwd, bare OSC 9 is a notification.
        assert_eq!(
            kinds(b"\x1b]9;9;C:\\work\x07"),
            vec![SequenceKind::WorkingDirectory]
        );
        assert_eq!(kinds(b"\x1b]9;done\x07"), vec![SequenceKind::Notification]);
    }

    #[test]
    fn string_sequences_dcs_apc_pm_sos() {
        let input = b"\x1bPz$rg\x1b\\\x1b_Gi=1;abc\x1b\\\x1b^private\x1b\\\x1bXsos\x1b\\ok";
        assert_eq!(
            kinds(input),
            vec![
                SequenceKind::Dcs,
                SequenceKind::Apc,
                SequenceKind::StringOther,
                SequenceKind::StringOther,
                SequenceKind::Text,
            ]
        );
    }

    #[test]
    fn charset_and_escape_finals() {
        assert_eq!(
            kinds(b"\x1b(B\x1b7\x1b8\x1bc"),
            vec![
                SequenceKind::Charset,
                SequenceKind::EscapeOther,
                SequenceKind::EscapeOther,
                // RIS full reset is a host command (proof4).
                SequenceKind::HostCommand,
            ]
        );
    }

    #[test]
    fn c1_single_byte_forms() {
        let input = b"\x9b31mred\x9d0;t\x9c";
        assert_eq!(
            kinds(input),
            vec![SequenceKind::Sgr, SequenceKind::Text, SequenceKind::Title]
        );
    }

    #[test]
    fn malformed_and_truncated_never_panic_or_hang() {
        for input in [
            b"\x1b".as_slice(),
            b"\x1b[".as_slice(),
            b"\x1b[38;2;".as_slice(),
            b"\x1b]52;c;unterminated".as_slice(),
            b"\x1b\x1b[31m".as_slice(),
            b"\x1b[31\x18after".as_slice(), // CAN aborts CSI
            b"\xff\xfe\x80abc".as_slice(),
            b"\xc3".as_slice(),         // truncated UTF-8
            b"\xed\xa0\x80".as_slice(), // surrogate, invalid
        ] {
            let report = scan(input);
            assert!(!report.sequences.is_empty(), "{input:?}");
            // Coverage: sequences tile the input exactly.
            let mut pos = 0;
            for s in &report.sequences {
                assert_eq!(s.start, pos, "{input:?}");
                pos = s.end;
            }
            assert_eq!(pos, input.len(), "{input:?}");
        }
        assert_eq!(
            kinds(b"\xff\xfe"),
            vec![SequenceKind::InvalidBytes, SequenceKind::InvalidBytes,]
        );
        assert_eq!(
            strip_sequences("caf\u{e9} \x1b[31mred\x1b[0m".as_bytes()),
            "café red"
        );
    }

    #[test]
    fn caps_bound_hostile_input() {
        // A CSI with far too many parameters is flagged, and the
        // following text is still found.
        let mut input = b"\x1b[".to_vec();
        input.extend(std::iter::repeat(b'9').take(10_000));
        input.extend_from_slice(b"mrest");
        let report = scan(&input);
        assert_eq!(report.sequences[0].kind, SequenceKind::Malformed);
        assert!(report.sequences[0].truncated);
        assert_eq!(report.sequences.last().unwrap().kind, SequenceKind::Text);

        // Oversized OSC payload: flagged truncated, resyncs after.
        let limits = ScanLimits {
            max_string_bytes: 16,
            ..Default::default()
        };
        let mut input = b"\x1b]52;c;".to_vec();
        input.extend(std::iter::repeat(b'A').take(1_000));
        input.extend_from_slice(b"\x07done");
        let report = scan_with_limits(&input, limits);
        assert_eq!(report.sequences[0].kind, SequenceKind::Clipboard);
        assert!(report.sequences[0].truncated);
        assert_eq!(report.sequences[0].risk(), Risk::Malformed);
        assert_eq!(report.sequences.last().unwrap().kind, SequenceKind::Text);

        // Input cap and sequence cap both report truncation.
        let limits = ScanLimits {
            max_input_bytes: 4,
            ..Default::default()
        };
        let report = scan_with_limits(b"abcdefgh", limits);
        assert!(report.truncated_input);
        assert_eq!(report.bytes_scanned, 4);
        let limits = ScanLimits {
            max_sequences: 2,
            ..Default::default()
        };
        let report = scan_with_limits(b"a\nb\nc", limits);
        assert!(report.truncated_input);
        assert_eq!(report.sequences.len(), 2);
    }

    #[test]
    fn sanitize_for_replay_drops_sensitive() {
        let input = b"\x1b]0;spoof\x07\x1b[31mred\x1b[0m \x1b]52;c;ZXZpbA==\x07\x1b[6n\x1b[14t\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\n";
        let clean = sanitize_for_replay(input, ReplayPolicy::default());
        assert_eq!(
            clean,
            b"\x1b[31mred\x1b[0m \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\n".to_vec()
        );
        assert!(!contains_risk_at_least(&clean, Risk::Sensitive));
        assert!(contains_risk_at_least(input, Risk::Sensitive));
        // Benign-only policy also drops modes and hyperlinks.
        let strict = ReplayPolicy {
            max_risk: Risk::Benign,
            keep_hyperlinks: false,
            keep_titles: false,
        };
        assert_eq!(
            sanitize_for_replay(b"\x1b[?1049h\x1b[31mx", strict),
            b"\x1b[31mx".to_vec()
        );
    }

    #[test]
    fn strip_keeps_only_text_and_whitespace() {
        let input = b"\x1b[1m$ ls\x1b[0m\r\nfile\tname\x07\n";
        assert_eq!(strip_sequences(input), "$ ls\nfile\tname\n");
    }
}
