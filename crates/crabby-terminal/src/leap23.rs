//! Leap-23: six more terminal subsystems the crate did not have.
//!
//! Leap-15..22 covered copy mode, hints, rect ops, HTML export, Win32 input, OSC 66, tab stops,
//! query replies, resize/scheme reports, legacy keys, soft fonts, user keys, the locator, media
//! copy, line attributes, VT52, ReGIS, Tektronix, kitty OSC 21, iTerm2 host commands, legacy
//! recordings, DEC hardware, mux passthrough, termcap, DECREQTPARM, DECTST, DECRQUPSS, DECRQDE,
//! ZMODEM, Kermit, DEC macros, page format, legacy OSC, legacy encodings, X/YMODEM, termios,
//! graphics encoding, SAUCE, PSF fonts, the UTF-8 stream decoder, xterm stacks, OSC 3008, kitty OSC
//! 5522, DEC state reports, CVD palette audit and the tmux format language. Earlier leaps covered
//! terminfo, shell-integration marks, tmux control mode, scrollback codec/index, history files and
//! keybinding profiles. Grepping for what is genuinely absent turned up the layer *around* the
//! terminal session — the protocols and file formats a terminal meets before, beside and underneath
//! the VT stream:
//!
//! - [`telnet`] — the Telnet protocol (RFC 854/855): IAC command/negotiation framing as a
//! chunk-split-safe state machine, RFC 1143-style loop-avoidance negotiation for both sides, and
//! the subnegotiations a terminal actually answers (NAWS, TERMINAL-TYPE, NEW-ENVIRON)
//! behind a default-deny policy for the dangerous options. Nothing in the crate spoke the protocol
//! `ssh_config.rs`'s predecessor still runs on embedded consoles everywhere.
//! - [`ls_colors`] — `LS_COLORS` and the `dircolors` database: indicator/extension parsing with
//! strict SGR validation, GNU precedence evaluation against file facts (orphan symlink,
//! sticky/other-writable, setuid, capability, …), `TERM`-conditional database compilation and the
//! GNU default palette. `color_scheme.rs` themes the terminal; nothing modelled the colours
//! programs *inside* it emit.
//! - [`shell_expand`] — POSIX/bash word expansion as data: parameter expansion
//! (`:-`, `:=`, `:?`, `:+`, `#`/`%` trimming, substring, pattern substitution, case modification,
//! `@Q`), a glob matcher (classes, POSIX classes, `FNM_PATHNAME`/`FNM_PERIOD`) and a full
//! arithmetic evaluator (`$((…))`: precedence, ternary, assignment, `base#n` literals,
//! short-circuit) with checked arithmetic. `prompt_theme.rs` parses prompts; nothing could expand
//! the words a shell would.
//! - [`inputrc`] — the GNU Readline `inputrc` format: `set` variables with typed validation,
//! key-sequence decoding (`\C-x`, `\M-x`, octal/hex), function-name and macro bindings scoped by
//! keymap, `$if`/`$else`/`$endif` conditionals and `$include` as a never-followed plan.
//! `keybindings.rs` is this app's own shortcuts; the file every bash user actually edits had no
//! parser.
//! - [`bdf_font`] — BDF bitmap fonts: header/properties, glyph records with bitmap validation,
//! coverage queries and a text layout plan using `DWIDTH` advances and baselines. Leap-21 did PSF console fonts and Leap-17 DECDLD soft fonts; the X11 bitmap format
//! every `xterm -fn` font ships in was absent.
//! - [`iso2022`] — the ISO/IEC 2022 code-extension framework underneath `charset.rs`'s
//! DEC-flavoured G0–G3 handling: 94/96 and multi-byte 94ⁿ/96ⁿ designation (JIS X 0208, GB 2312, KS
//! X 1001, ISO 8859 family), GL/GR invocation, single shifts, C0/C1 designation, DOCS (`ESC % G`
//! UTF-8 return), announcement sequences, a chunk-split-safe stream decoder.
//!
//! Hostile-input discipline, as everywhere in this crate: every input is length- and count-capped
//! *before* allocation (pre-allocation is `min(claimed, cap)`, never a claimed length), parameters
//! outside their documented ranges are refused rather than clamped into a different request, forged
//! public-field structs are re-validated at entry points, products are capped as products,
//! arithmetic is checked or saturating, scans are linear or explicitly bounded, nothing panics on
//! arbitrary bytes or text, retained state is bounded, and every `summary` is counts/shape only —
//! environment values, macro text, file names, glyph bitmaps and expanded words never appear in
//! one.

pub mod telnet {
    //! Telnet (RFC 854/855): framing, negotiation, subnegotiation.
    //!
    //! The wire is a byte stream in which `IAC` (255) introduces commands; a literal 255 in data is
    //! doubled. Negotiation verbs are `WILL`/`WONT` (the sender will/won't perform an option) and
    //! `DO`/`DONT` (the sender asks the peer to perform it). Subnegotiations `IAC SB option … IAC
    //! SE` carry option payloads in which 255 is likewise doubled.
    //!
    //! [`Decoder`] is chunk-split-safe: a chunk may end inside `IAC SB …`, between `CR` and its
    //! mandatory `LF`/`NUL` follower, or anywhere else. Retained subnegotiation payload is capped;
    //! an over-long payload is dropped and counted, and the decoder resynchronises at `IAC SE`
    //! rather than retaining unbounded peer-controlled state.
    //!
    //! [`Negotiator`] implements the loop-avoidance discipline of RFC 1143 (the "Q method") in
    //! substance: a side only sends a verb when its state actually changes, redundant peer verbs
    //! are ignored instead of answered (answering them is how negotiation loops start), a request
    //! made while the opposite request is still unacknowledged is queued rather than sent, and
    //! enabling an option the policy does not allow is refused. Dangerous options (AUTHENTICATION,
    //! ENCRYPT, ENVIRON, NEW-ENVIRON, COM-PORT-OPTION) are refused unless explicitly allowed: they
    //! leak credentials, environment or a serial port.

    /// Interpret As Command.
    pub const IAC: u8 = 255;
    /// End of subnegotiation.
    pub const SE: u8 = 240;
    /// No operation.
    pub const NOP: u8 = 241;
    /// Data Mark.
    pub const DM: u8 = 242;
    /// Break.
    pub const BRK: u8 = 243;
    /// Interrupt Process.
    pub const IP: u8 = 244;
    /// Abort Output.
    pub const AO: u8 = 245;
    /// Are You There.
    pub const AYT: u8 = 246;
    /// Erase Character.
    pub const EC: u8 = 247;
    /// Erase Line.
    pub const EL: u8 = 248;
    /// Go Ahead.
    pub const GA: u8 = 249;
    /// Begin subnegotiation.
    pub const SB: u8 = 250;
    /// Sender will perform the option.
    pub const WILL: u8 = 251;
    /// Sender will not perform the option.
    pub const WONT: u8 = 252;
    /// Sender asks the peer to perform the option.
    pub const DO: u8 = 253;
    /// Sender asks the peer not to perform the option.
    pub const DONT: u8 = 254;

    /// Most bytes retained for one subnegotiation payload.
    pub const MAX_SB_PAYLOAD: usize = 4_096;
    /// Most bytes accepted in one `feed` call.
    pub const MAX_FEED: usize = 1 << 20;
    /// Most distinct options tracked per negotiator side.
    pub const MAX_OPTIONS: usize = 64;

    /// Well-known option codes (RFC 855 registry, terminal subset).
    pub mod opt {
        pub const BINARY: u8 = 0;
        pub const ECHO: u8 = 1;
        pub const SUPPRESS_GO_AHEAD: u8 = 3;
        pub const STATUS: u8 = 5;
        pub const TIMING_MARK: u8 = 6;
        pub const LOGOUT: u8 = 18;
        pub const TERMINAL_TYPE: u8 = 24;
        pub const END_OF_RECORD: u8 = 25;
        pub const TERMINAL_SPEED: u8 = 32;
        pub const FLOW_CONTROL: u8 = 33;
        pub const LINEMODE: u8 = 34;
        pub const X_DISPLAY_LOCATION: u8 = 35;
        pub const ENVIRONMENT: u8 = 36;
        pub const AUTHENTICATION: u8 = 37;
        pub const ENCRYPT: u8 = 38;
        pub const NEW_ENVIRONMENT: u8 = 39;
        pub const CHARSET: u8 = 42;
        pub const COM_PORT: u8 = 44;
    }

    /// Options that leak credentials, environment or hardware and are refused unless a policy
    /// explicitly allows them.
    pub fn is_dangerous(option: u8) -> bool {
        matches!(
            option,
            opt::ENVIRONMENT
                | opt::AUTHENTICATION
                | opt::ENCRYPT
                | opt::NEW_ENVIRONMENT
                | opt::COM_PORT
        )
    }

    /// One decoded unit from the wire.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Event {
        /// Application data with `IAC IAC` un-doubled and the NVT `CR NUL` pair collapsed to `CR`
        /// (`CR LF` is preserved).
        Data(Vec<u8>),
        /// A two-byte command (`NOP`, `GA`, `AYT`, …).
        Command(u8),
        /// `WILL`/`WONT`/`DO`/`DONT` for an option.
        Negotiation { verb: u8, option: u8 },
        /// `IAC SB option payload IAC SE`, payload un-doubled.
        Subnegotiation { option: u8, payload: Vec<u8> },
        /// A subnegotiation exceeded [`MAX_SB_PAYLOAD`] and was dropped; decoding resynchronised at
        /// its `IAC SE`.
        SubnegotiationDropped { option: u8, bytes: usize },
        /// A bare `IAC` followed by a byte that is not a command (below `SE` and not `IAC` itself).
        /// The byte is reported and discarded, never delivered as data.
        ProtocolError { byte: u8 },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Data,
        /// Saw `CR`; the next byte decides `CR LF` vs `CR NUL`.
        Cr,
        Iac,
        Verb(u8),
        /// Inside SB, before the option byte.
        SbOption,
        Sb(u8),
        SbIac(u8),
        /// Dropping an over-long SB payload until `IAC SE`.
        SbDrop(u8),
        SbDropIac(u8),
    }

    /// Chunk-split-safe Telnet stream decoder.
    #[derive(Debug, Clone)]
    pub struct Decoder {
        state: State,
        payload: Vec<u8>,
        dropped: usize,
        pub data_bytes: usize,
        pub commands: usize,
        pub negotiations: usize,
        pub subnegotiations: usize,
        pub errors: usize,
    }

    impl Default for Decoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Decoder {
        pub fn new() -> Self {
            Self {
                state: State::Data,
                payload: Vec::new(),
                dropped: 0,
                data_bytes: 0,
                commands: 0,
                negotiations: 0,
                subnegotiations: 0,
                errors: 0,
            }
        }

        /// Whether a partial command/subnegotiation is pending (i.e. the stream ended
        /// mid-sequence).
        pub fn is_pending(&self) -> bool {
            self.state != State::Data
        }

        /// Feed one chunk; returns the events it completed. Chunks longer than [`MAX_FEED`] are
        /// truncated to the cap (the excess is the caller's to re-feed).
        pub fn feed(&mut self, chunk: &[u8]) -> Vec<Event> {
            let chunk = &chunk[..chunk.len().min(MAX_FEED)];
            let mut events = Vec::new();
            let mut data: Vec<u8> = Vec::new();
            for &b in chunk {
                match self.state {
                    State::Data => match b {
                        IAC => self.state = State::Iac,
                        b'\r' => self.state = State::Cr,
                        _ => data.push(b),
                    },
                    State::Cr => match b {
                        b'\n' => {
                            data.extend_from_slice(b"\r\n");
                            self.state = State::Data;
                        }
                        0 => {
                            data.push(b'\r');
                            self.state = State::Data;
                        }
                        IAC => {
                            data.push(b'\r');
                            self.state = State::Iac;
                        }
                        b'\r' => data.push(b'\r'),
                        _ => {
                            // Bare CR not followed by LF/NUL is a
                            // protocol violation; deliver the CR
                            // and reprocess this byte as data.
                            data.push(b'\r');
                            data.push(b);
                            self.state = State::Data;
                        }
                    },
                    State::Iac => match b {
                        IAC => {
                            data.push(IAC);
                            self.state = State::Data;
                        }
                        WILL | WONT | DO | DONT => self.state = State::Verb(b),
                        SB => self.state = State::SbOption,
                        SE | NOP | DM | BRK | IP | AO | AYT | EC | EL | GA => {
                            self.flush(&mut events, &mut data);
                            self.commands = self.commands.saturating_add(1);
                            events.push(Event::Command(b));
                            self.state = State::Data;
                        }
                        _ => {
                            self.flush(&mut events, &mut data);
                            self.errors = self.errors.saturating_add(1);
                            events.push(Event::ProtocolError { byte: b });
                            self.state = State::Data;
                        }
                    },
                    State::Verb(verb) => {
                        self.flush(&mut events, &mut data);
                        self.negotiations = self.negotiations.saturating_add(1);
                        events.push(Event::Negotiation { verb, option: b });
                        self.state = State::Data;
                    }
                    State::SbOption => {
                        self.payload.clear();
                        self.dropped = 0;
                        self.state = State::Sb(b);
                    }
                    State::Sb(option) => match b {
                        IAC => self.state = State::SbIac(option),
                        _ => {
                            if self.payload.len() >= MAX_SB_PAYLOAD {
                                self.dropped = self.payload.len() + 1;
                                self.payload.clear();
                                self.payload.shrink_to_fit();
                                self.state = State::SbDrop(option);
                            } else {
                                self.payload.push(b);
                            }
                        }
                    },
                    State::SbIac(option) => match b {
                        SE => {
                            self.flush(&mut events, &mut data);
                            self.subnegotiations = self.subnegotiations.saturating_add(1);
                            events.push(Event::Subnegotiation {
                                option,
                                payload: std::mem::take(&mut self.payload),
                            });
                            self.state = State::Data;
                        }
                        IAC => {
                            if self.payload.len() >= MAX_SB_PAYLOAD {
                                self.dropped = self.payload.len() + 1;
                                self.payload.clear();
                                self.payload.shrink_to_fit();
                                self.state = State::SbDrop(option);
                            } else {
                                self.payload.push(IAC);
                                self.state = State::Sb(option);
                            }
                        }
                        _ => {
                            // IAC inside SB not followed by SE/IAC:
                            // abandon the subnegotiation, report,
                            // and treat the byte as a command byte
                            // only if it is one; else discard.
                            self.flush(&mut events, &mut data);
                            self.payload.clear();
                            self.errors = self.errors.saturating_add(1);
                            events.push(Event::ProtocolError { byte: b });
                            self.state = State::Data;
                        }
                    },
                    State::SbDrop(option) => {
                        self.dropped = self.dropped.saturating_add(1);
                        if b == IAC {
                            self.state = State::SbDropIac(option);
                        }
                    }
                    State::SbDropIac(option) => match b {
                        SE => {
                            self.flush(&mut events, &mut data);
                            self.errors = self.errors.saturating_add(1);
                            events.push(Event::SubnegotiationDropped {
                                option,
                                bytes: self.dropped,
                            });
                            self.dropped = 0;
                            self.state = State::Data;
                        }
                        IAC => {
                            self.dropped = self.dropped.saturating_add(1);
                            self.state = State::SbDrop(option);
                        }
                        _ => {
                            self.dropped = self.dropped.saturating_add(1);
                            self.state = State::SbDrop(option);
                        }
                    },
                }
            }
            self.flush(&mut events, &mut data);
            events
        }

        fn flush(&mut self, events: &mut Vec<Event>, data: &mut Vec<u8>) {
            if !data.is_empty() {
                self.data_bytes = self.data_bytes.saturating_add(data.len());
                events.push(Event::Data(std::mem::take(data)));
            }
        }

        /// Counts-only summary; payload bytes never appear.
        pub fn summary(&self) -> String {
            format!(
                "telnet data={} commands={} negotiations={} subnegotiations={} errors={} pending={}",
                self.data_bytes,
                self.commands,
                self.negotiations,
                self.subnegotiations,
                self.errors,
                self.is_pending()
            )
        }
    }

    /// Escape data for the wire: double every `IAC`, and ensure a bare `CR` not followed by `LF`
    /// gains its `NUL` follower.
    pub fn escape_data(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().min(MAX_FEED));
        for (i, &b) in data.iter().take(MAX_FEED).enumerate() {
            match b {
                IAC => out.extend_from_slice(&[IAC, IAC]),
                b'\r' => {
                    out.push(b'\r');
                    if data.get(i + 1) != Some(&b'\n') {
                        out.push(0);
                    }
                }
                _ => out.push(b),
            }
        }
        out
    }

    /// Frame a subnegotiation: `IAC SB option payload IAC SE` with payload `IAC`s doubled. Payloads
    /// over the cap are refused (`None`), never truncated into a different message.
    pub fn frame_subnegotiation(option: u8, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() > MAX_SB_PAYLOAD {
            return None;
        }
        let mut out = Vec::with_capacity(payload.len() + 5);
        out.extend_from_slice(&[IAC, SB, option]);
        for &b in payload {
            if b == IAC {
                out.push(IAC);
            }
            out.push(b);
        }
        out.extend_from_slice(&[IAC, SE]);
        Some(out)
    }

    /// Which side of an option a state entry describes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Side {
        /// We perform it; we send WILL/WONT, peer sends DO/DONT.
        Us,
        /// Peer performs it; we send DO/DONT, peer sends WILL/WONT.
        Them,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct OptionState {
        current: bool,
        pending: Option<bool>,
        queued: Option<bool>,
    }

    /// Negotiation policy: which options may be enabled on each side. Dangerous options
    /// additionally require explicit listing even if a broad allow is configured.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Policy {
        pub allow_us: Vec<u8>,
        pub allow_them: Vec<u8>,
    }

    impl Default for Policy {
        /// A conservative terminal: we offer terminal type, NAWS (via TERMINAL-TYPE's sibling
        /// options the caller adds), SGA and binary; we accept echo/SGA/binary/EOR from the peer.
        /// Nothing dangerous.
        fn default() -> Self {
            Self {
                allow_us: vec![
                    opt::BINARY,
                    opt::SUPPRESS_GO_AHEAD,
                    opt::TERMINAL_TYPE,
                    opt::TERMINAL_SPEED,
                    opt::X_DISPLAY_LOCATION,
                    opt::STATUS,
                    opt::TIMING_MARK,
                    opt::CHARSET,
                ],
                allow_them: vec![
                    opt::BINARY,
                    opt::ECHO,
                    opt::SUPPRESS_GO_AHEAD,
                    opt::END_OF_RECORD,
                    opt::FLOW_CONTROL,
                    opt::TIMING_MARK,
                ],
            }
        }
    }

    impl Policy {
        fn allows(&self, side: Side, option: u8) -> bool {
            let list = match side {
                Side::Us => &self.allow_us,
                Side::Them => &self.allow_them,
            };
            list.iter().take(MAX_OPTIONS).any(|&o| o == option)
        }
    }

    /// Loop-avoiding negotiator for both sides of every option.
    #[derive(Debug, Clone)]
    pub struct Negotiator {
        policy: Policy,
        us: Vec<(u8, OptionState)>,
        them: Vec<(u8, OptionState)>,
        pub refused: usize,
        pub redundant_ignored: usize,
    }

    impl Negotiator {
        pub fn new(policy: Policy) -> Self {
            Self {
                policy,
                us: Vec::new(),
                them: Vec::new(),
                refused: 0,
                redundant_ignored: 0,
            }
        }

        fn entry(&mut self, side: Side, option: u8) -> Option<&mut OptionState> {
            let table = match side {
                Side::Us => &mut self.us,
                Side::Them => &mut self.them,
            };
            if let Some(pos) = table.iter().position(|(o, _)| *o == option) {
                return Some(&mut table[pos].1);
            }
            if table.len() >= MAX_OPTIONS {
                return None;
            }
            table.push((
                option,
                OptionState {
                    current: false,
                    pending: None,
                    queued: None,
                },
            ));
            let last = table.len() - 1;
            Some(&mut table[last].1)
        }

        fn peek(&self, side: Side, option: u8) -> OptionState {
            let table = match side {
                Side::Us => &self.us,
                Side::Them => &self.them,
            };
            table
                .iter()
                .find(|(o, _)| *o == option)
                .map(|(_, s)| *s)
                .unwrap_or(OptionState {
                    current: false,
                    pending: None,
                    queued: None,
                })
        }

        pub fn is_enabled(&self, side: Side, option: u8) -> bool {
            self.peek(side, option).current
        }

        fn send_verb(side: Side, enable: bool) -> u8 {
            match (side, enable) {
                (Side::Us, true) => WILL,
                (Side::Us, false) => WONT,
                (Side::Them, true) => DO,
                (Side::Them, false) => DONT,
            }
        }

        /// We decide to enable/disable an option. Returns the bytes to send, or `None` when already
        /// in that state, already pending, queued behind the opposite request, refused by policy,
        /// or the option table is full.
        pub fn decide(&mut self, side: Side, option: u8, enable: bool) -> Option<[u8; 3]> {
            if enable && !self.policy.allows(side, option) {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            let st = self.entry(side, option)?;
            if let Some(p) = st.pending {
                if p != enable {
                    st.queued = Some(enable);
                }
                return None;
            }
            if st.current == enable {
                return None;
            }
            st.pending = Some(enable);
            Some([IAC, Self::send_verb(side, enable), option])
        }

        /// A negotiation verb arrived from the peer. Returns the reply bytes to send, if any.
        /// Redundant verbs (asking for the state already in effect, with nothing pending) are
        /// ignored — answering them is the classic loop.
        pub fn receive(&mut self, verb: u8, option: u8) -> Option<[u8; 3]> {
            let (side, target) = match verb {
                DO => (Side::Us, true),
                DONT => (Side::Us, false),
                WILL => (Side::Them, true),
                WONT => (Side::Them, false),
                _ => return None,
            };
            let allowed = self.policy.allows(side, option);
            let st = self.entry(side, option)?;
            if let Some(p) = st.pending {
                if p == target {
                    // Acknowledgement of our request.
                    st.current = target;
                    st.pending = None;
                } else {
                    // Refusal / countermand: state unchanged.
                    st.pending = None;
                }
                if let Some(q) = st.queued.take() {
                    if q != st.current {
                        st.pending = Some(q);
                        return Some([IAC, Self::send_verb(side, q), option]);
                    }
                }
                return None;
            }
            if st.current == target {
                self.redundant_ignored = self.redundant_ignored.saturating_add(1);
                return None;
            }
            if target && !allowed {
                self.refused = self.refused.saturating_add(1);
                // Refuse with the negative verb for our side.
                return Some([IAC, Self::send_verb(side, false), option]);
            }
            // Accept: disabling is always accepted; enabling only
            // reached here when policy allows it.
            st.current = target;
            Some([IAC, Self::send_verb(side, target), option])
        }

        /// Enabled options on a side, ascending.
        pub fn enabled(&self, side: Side) -> Vec<u8> {
            let table = match side {
                Side::Us => &self.us,
                Side::Them => &self.them,
            };
            let mut out: Vec<u8> = table
                .iter()
                .filter(|(_, s)| s.current)
                .map(|(o, _)| *o)
                .collect();
            out.sort_unstable();
            out
        }

        pub fn summary(&self) -> String {
            format!(
                "telnet-neg us={} them={} refused={} redundant={}",
                self.enabled(Side::Us).len(),
                self.enabled(Side::Them).len(),
                self.refused,
                self.redundant_ignored
            )
        }
    }

    // ---- Subnegotiation payloads -------------------------------------

    /// NAWS (RFC 1073): window size in character cells.
    pub fn naws_payload(cols: u16, rows: u16) -> [u8; 4] {
        let [ch, cl] = cols.to_be_bytes();
        let [rh, rl] = rows.to_be_bytes();
        [ch, cl, rh, rl]
    }

    /// Parse a NAWS payload; exactly four bytes, both dimensions non-zero (zero is the peer saying
    /// "unknown", reported as `None` rather than a 0-cell window).
    pub fn parse_naws(payload: &[u8]) -> Option<(u16, u16)> {
        if payload.len() != 4 {
            return None;
        }
        let cols = u16::from_be_bytes([payload[0], payload[1]]);
        let rows = u16::from_be_bytes([payload[2], payload[3]]);
        if cols == 0 || rows == 0 {
            return None;
        }
        Some((cols, rows))
    }

    /// TERMINAL-TYPE (RFC 1091): `IS` = 0, `SEND` = 1.
    pub const TTYPE_IS: u8 = 0;
    pub const TTYPE_SEND: u8 = 1;

    /// Build a TERMINAL-TYPE `IS` payload. The name is validated to printable ASCII without spaces
    /// (a name is data the peer may log or match against a termcap database; controls in it are an
    /// injection).
    pub fn ttype_is_payload(name: &str) -> Option<Vec<u8>> {
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return None;
        }
        let mut out = vec![TTYPE_IS];
        out.extend_from_slice(name.as_bytes());
        Some(out)
    }

    /// Parse TERMINAL-TYPE: `Ok(name)` for `IS`, `Err(())` for a well-formed `SEND`, `None` for
    /// anything else. Repeated `SEND`s cycle the name list per RFC 1091; that state is the
    /// caller's, this only classifies.
    pub fn parse_ttype(payload: &[u8]) -> Option<Result<String, ()>> {
        match payload.split_first() {
            Some((&TTYPE_SEND, [])) => Some(Err(())),
            Some((&TTYPE_IS, name))
                if !name.is_empty()
                    && name.len() <= 64
                    && name.iter().all(|b| (0x21..=0x7e).contains(b)) =>
            {
                Some(Ok(String::from_utf8_lossy(name).into_owned()))
            }
            _ => None,
        }
    }

    /// NEW-ENVIRON (RFC 1572) type bytes.
    pub mod environ {
        pub const IS: u8 = 0;
        pub const SEND: u8 = 1;
        pub const INFO: u8 = 2;
        pub const VAR: u8 = 0;
        pub const VALUE: u8 = 1;
        pub const ESC: u8 = 2;
        pub const USERVAR: u8 = 3;
    }

    /// Variable names that must never be sent to a peer even if allow-listed by mistake: they carry
    /// credentials or tokens.
    pub fn is_sensitive_env_name(name: &str) -> bool {
        let upper = name.to_ascii_uppercase();
        [
            "PASSWORD",
            "PASSWD",
            "SECRET",
            "TOKEN",
            "API_KEY",
            "APIKEY",
            "PRIVATE",
            "CREDENTIAL",
            "AWS_",
            "SESSION",
            "COOKIE",
            "AUTH",
        ]
        .iter()
        .any(|needle| upper.contains(needle))
    }

    /// Build a NEW-ENVIRON `IS`/`INFO` payload from allow-listed variables only. Sensitive names
    /// are dropped even when allow-listed; the returned count says how many were dropped so the
    /// caller can log the policy decision without logging values. `ESC` (2) quotes
    /// VAR/VALUE/ESC/USERVAR bytes inside names and values.
    pub fn environ_is_payload(
        vars: &[(String, String)],
        allow: &[&str],
        info: bool,
    ) -> (Vec<u8>, usize) {
        let mut out = vec![if info { environ::INFO } else { environ::IS }];
        let mut dropped = vars.len().saturating_sub(64);
        for (name, value) in vars.iter().take(64) {
            let valid_name = !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !valid_name
                || is_sensitive_env_name(name)
                || !allow.iter().take(64).any(|a| *a == name.as_str())
                || value.len() > 1_024
            {
                dropped += 1;
                continue;
            }
            // Fit-check whole before appending (proof23):
            // truncating mid-variable reports a cut value
            // as complete and hides the dropped rest.
            let escaped = |b: &[u8]| b.len() + b.iter().filter(|x| matches!(x, 0..=3)).count();
            let need = 2 + escaped(name.as_bytes()) + escaped(value.as_bytes());
            if out.len() + need > MAX_SB_PAYLOAD {
                dropped += 1;
                continue;
            }
            out.push(environ::VAR);
            push_environ_escaped(&mut out, name.as_bytes());
            out.push(environ::VALUE);
            push_environ_escaped(&mut out, value.as_bytes());
        }
        (out, dropped)
    }

    fn push_environ_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
        for &b in bytes {
            if matches!(
                b,
                environ::VAR | environ::VALUE | environ::ESC | environ::USERVAR
            ) {
                out.push(environ::ESC);
            }
            out.push(b);
        }
    }

    /// Parse a NEW-ENVIRON `IS`/`INFO` payload into name/value pairs (a `VAR` with no `VALUE`
    /// yields `None`: "undefined", distinct from empty). Bounded: at most 64 pairs, names 64 bytes,
    /// values 1024; anything beyond is refused whole, not truncated into a different environment.
    pub fn parse_environ(payload: &[u8]) -> Option<Vec<(String, Option<String>)>> {
        let (&kind, rest) = payload.split_first()?;
        if kind != environ::IS && kind != environ::INFO {
            return None;
        }
        let mut pairs: Vec<(String, Option<String>)> = Vec::new();
        let mut i = 0usize;
        let read_token = |rest: &[u8], i: &mut usize| -> Option<Vec<u8>> {
            let mut tok = Vec::new();
            while *i < rest.len() {
                match rest[*i] {
                    environ::ESC => {
                        *i += 1;
                        let &b = rest.get(*i)?;
                        tok.push(b);
                        *i += 1;
                    }
                    environ::VAR | environ::VALUE | environ::USERVAR => break,
                    b => {
                        tok.push(b);
                        *i += 1;
                    }
                }
                if tok.len() > 1_024 {
                    return None;
                }
            }
            Some(tok)
        };
        while i < rest.len() {
            if pairs.len() >= 64 {
                return None;
            }
            let marker = rest[i];
            if marker != environ::VAR && marker != environ::USERVAR {
                return None;
            }
            i += 1;
            let name = read_token(rest, &mut i)?;
            if name.is_empty() || name.len() > 64 {
                return None;
            }
            let value = if i < rest.len() && rest[i] == environ::VALUE {
                i += 1;
                Some(String::from_utf8_lossy(&read_token(rest, &mut i)?).into_owned())
            } else {
                None
            };
            pairs.push((String::from_utf8_lossy(&name).into_owned(), value));
        }
        Some(pairs)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn framing_and_chunk_splits() {
            let wire = [
                b'h',
                b'i',
                IAC,
                IAC,
                b'\r',
                0,
                b'x',
                IAC,
                WILL,
                opt::ECHO,
                IAC,
                SB,
                opt::TERMINAL_TYPE,
                0,
                b'v',
                b't',
                IAC,
                SE,
                IAC,
                GA,
            ];
            let mut whole = Decoder::new();
            let events = whole.feed(&wire);
            assert_eq!(
                events,
                vec![
                    Event::Data(b"hi\xff\rx".to_vec()),
                    Event::Negotiation {
                        verb: WILL,
                        option: opt::ECHO
                    },
                    Event::Subnegotiation {
                        option: opt::TERMINAL_TYPE,
                        payload: b"\0vt".to_vec()
                    },
                    Event::Command(GA),
                ]
            );
            // Every two-chunk split decodes identically (data may
            // fragment, so compare the non-data events and the
            // concatenated data).
            for cut in 0..=wire.len() {
                let mut d = Decoder::new();
                let mut ev = d.feed(&wire[..cut]);
                ev.extend(d.feed(&wire[cut..]));
                let data: Vec<u8> = ev
                    .iter()
                    .filter_map(|e| match e {
                        Event::Data(b) => Some(b.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                assert_eq!(data, b"hi\xff\rx".to_vec(), "cut {cut}");
                assert_eq!(
                    ev.iter().filter(|e| !matches!(e, Event::Data(_))).count(),
                    3,
                    "cut {cut}"
                );
            }
        }

        #[test]
        fn cr_rules_and_escape_round_trip() {
            let mut d = Decoder::new();
            assert_eq!(d.feed(b"a\r\nb"), vec![Event::Data(b"a\r\nb".to_vec())]);
            let raw = b"a\rb\xffc\r\n";
            let escaped = escape_data(raw);
            assert_eq!(escaped, b"a\r\0b\xff\xffc\r\n".to_vec());
            let mut d = Decoder::new();
            assert_eq!(d.feed(&escaped), vec![Event::Data(raw.to_vec())]);
        }

        #[test]
        fn hostile_streams() {
            let mut d = Decoder::new();
            assert_eq!(d.feed(&[IAC, 65]), vec![Event::ProtocolError { byte: 65 }]);
            // Over-long SB is dropped and resynchronised.
            let mut wire = vec![IAC, SB, 99];
            wire.extend(std::iter::repeat_n(b'A', MAX_SB_PAYLOAD + 10));
            wire.extend_from_slice(&[IAC, SE, b'z']);
            let ev = d.feed(&wire);
            assert!(matches!(
                ev[0],
                Event::SubnegotiationDropped { option: 99, .. }
            ));
            assert_eq!(ev[1], Event::Data(b"z".to_vec()));
            // Unterminated SB just stays pending.
            let mut d = Decoder::new();
            assert!(d.feed(&[IAC, SB, 1, 2]).is_empty());
            assert!(d.is_pending());
            assert!(frame_subnegotiation(1, &vec![0u8; MAX_SB_PAYLOAD + 1]).is_none());
        }

        #[test]
        fn negotiation_loop_avoidance() {
            let mut n = Negotiator::new(Policy::default());
            // Peer asks us to do TERMINAL-TYPE: accept with WILL.
            assert_eq!(
                n.receive(DO, opt::TERMINAL_TYPE),
                Some([IAC, WILL, opt::TERMINAL_TYPE])
            );
            assert!(n.is_enabled(Side::Us, opt::TERMINAL_TYPE));
            // Redundant DO is ignored, not answered (the loop).
            assert_eq!(n.receive(DO, opt::TERMINAL_TYPE), None);
            assert_eq!(n.redundant_ignored, 1);
            // Dangerous option refused even though peer insists.
            assert_eq!(
                n.receive(WILL, opt::AUTHENTICATION),
                Some([IAC, DONT, opt::AUTHENTICATION])
            );
            assert!(!n.is_enabled(Side::Them, opt::AUTHENTICATION));
            // Our own request, acked.
            assert_eq!(
                n.decide(Side::Them, opt::ECHO, true),
                Some([IAC, DO, opt::ECHO])
            );
            assert_eq!(n.decide(Side::Them, opt::ECHO, true), None);
            assert_eq!(n.receive(WILL, opt::ECHO), None);
            assert!(n.is_enabled(Side::Them, opt::ECHO));
            // Queue: disable while enable is pending.
            let mut n = Negotiator::new(Policy::default());
            assert!(n.decide(Side::Us, opt::BINARY, true).is_some());
            assert_eq!(n.decide(Side::Us, opt::BINARY, false), None);
            // Ack arrives; queued WONT is sent immediately.
            assert_eq!(n.receive(DO, opt::BINARY), Some([IAC, WONT, opt::BINARY]));
            assert_eq!(n.receive(DONT, opt::BINARY), None);
            assert!(!n.is_enabled(Side::Us, opt::BINARY));
            // Refusal of our request leaves state off.
            let mut n = Negotiator::new(Policy::default());
            assert!(n.decide(Side::Us, opt::BINARY, true).is_some());
            assert_eq!(n.receive(DONT, opt::BINARY), None);
            assert!(!n.is_enabled(Side::Us, opt::BINARY));
            // Policy refuses our own dangerous enable.
            assert_eq!(n.decide(Side::Us, opt::NEW_ENVIRONMENT, true), None);
        }

        #[test]
        fn subnegotiation_payloads() {
            assert_eq!(parse_naws(&naws_payload(80, 24)), Some((80, 24)));
            assert_eq!(parse_naws(&naws_payload(0, 24)), None);
            assert_eq!(parse_naws(&[0, 80, 0]), None);
            // 255 inside NAWS doubles on the wire and un-doubles.
            let framed = frame_subnegotiation(31, &naws_payload(255, 24)).unwrap();
            let mut d = Decoder::new();
            let ev = d.feed(&framed);
            assert_eq!(
                ev,
                vec![Event::Subnegotiation {
                    option: 31,
                    payload: naws_payload(255, 24).to_vec()
                }]
            );
            assert_eq!(
                parse_ttype(&ttype_is_payload("xterm-256color").unwrap()),
                Some(Ok("xterm-256color".to_string()))
            );
            assert!(ttype_is_payload("bad name").is_none());
            assert!(ttype_is_payload("evil\x1b[31m").is_none());
            assert_eq!(parse_ttype(&[TTYPE_SEND]), Some(Err(())));
        }

        #[test]
        fn environ_policy_and_parse() {
            let vars = vec![
                ("TERM".to_string(), "xterm".to_string()),
                ("AWS_SECRET_ACCESS_KEY".to_string(), "hunter2".to_string()),
                ("USER".to_string(), "remy".to_string()),
                ("NOT_ALLOWED".to_string(), "x".to_string()),
            ];
            let (payload, dropped) =
                environ_is_payload(&vars, &["TERM", "USER", "AWS_SECRET_ACCESS_KEY"], false);
            assert_eq!(dropped, 2);
            let parsed = parse_environ(&payload).unwrap();
            assert_eq!(
                parsed,
                vec![
                    ("TERM".to_string(), Some("xterm".to_string())),
                    ("USER".to_string(), Some("remy".to_string())),
                ]
            );
            assert!(is_sensitive_env_name("my_api_token"));
            assert!(!is_sensitive_env_name("TERM"));
            // Undefined vs empty.
            let payload = vec![0, environ::VAR, b'A', environ::VAR, b'B', environ::VALUE];
            assert_eq!(
                parse_environ(&payload).unwrap(),
                vec![("A".into(), None), ("B".into(), Some(String::new()))]
            );
            // ESC-quoted value bytes round-trip.
            let vars = vec![("X".to_string(), "\x00\x01\x02\x03".to_string())];
            let (payload, _) = environ_is_payload(&vars, &["X"], true);
            assert_eq!(
                parse_environ(&payload).unwrap()[0].1.as_deref(),
                Some("\x00\x01\x02\x03")
            );
        }

        #[test]
        fn dangerous_options() {
            assert!(is_dangerous(opt::COM_PORT));
            assert!(is_dangerous(opt::AUTHENTICATION));
            assert!(!is_dangerous(opt::TERMINAL_TYPE));
        }
    }
}

pub mod ls_colors {
    //! `LS_COLORS` and the `dircolors` database (GNU coreutils).
    //!
    //! `LS_COLORS` is a colon-separated list of `key=value` where a key is either a two-letter
    //! indicator (`di` directory, `ln` symlink, `or` orphan symlink, `ex` executable, `su` setuid,
    //! `tw` sticky+other-writable, …) or a filename pattern (`*.tar.gz`) and the value is an SGR
    //! parameter string (`01;34`, `38;5;196`, `48;2;1;2;3`), with `ln=target` as the one non-SGR
    //! value. The `dircolors` database is the human-editable source form: `TERM` conditionals,
    //! keyword lines (`DIR 01;34`) and extension lines (`.tar 01;31`), compiled to `LS_COLORS`.
    //!
    //! Values are validated as SGR, never passed through raw: an `LS_COLORS` from a dotfiles repo
    //! is untrusted input that ends up inside escape sequences, so anything that is not digits and
    //! semicolons forming known SGR parameters (with 256-colour and RGB forms range-checked) is
    //! refused and counted, not emitted.

    /// Most entries retained from one `LS_COLORS` string.
    pub const MAX_ENTRIES: usize = 1_024;
    /// Most bytes accepted for one `LS_COLORS`/database input.
    pub const MAX_INPUT: usize = 256 * 1_024;
    /// Longest filename pattern retained.
    pub const MAX_PATTERN: usize = 128;

    /// Two-letter indicator keys, with dircolors keywords.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Indicator {
        Normal,
        File,
        Directory,
        Symlink,
        Orphan,
        Missing,
        Executable,
        Pipe,
        Socket,
        BlockDevice,
        CharDevice,
        Door,
        Setuid,
        Setgid,
        StickyOtherWritable,
        OtherWritable,
        Sticky,
        Capability,
        MultiHardlink,
        Reset,
        LeftCode,
        RightCode,
        EndCode,
    }

    impl Indicator {
        const TABLE: [(Indicator, &'static str, &'static str); 23] = [
            (Indicator::Normal, "no", "NORMAL"),
            (Indicator::File, "fi", "FILE"),
            (Indicator::Directory, "di", "DIR"),
            (Indicator::Symlink, "ln", "LINK"),
            (Indicator::Orphan, "or", "ORPHAN"),
            (Indicator::Missing, "mi", "MISSING"),
            (Indicator::Executable, "ex", "EXEC"),
            (Indicator::Pipe, "pi", "PIPE"),
            (Indicator::Socket, "so", "SOCK"),
            (Indicator::BlockDevice, "bd", "BLOCK"),
            (Indicator::CharDevice, "cd", "CHAR"),
            (Indicator::Door, "do", "DOOR"),
            (Indicator::Setuid, "su", "SETUID"),
            (Indicator::Setgid, "sg", "SETGID"),
            (
                Indicator::StickyOtherWritable,
                "tw",
                "STICKY_OTHER_WRITABLE",
            ),
            (Indicator::OtherWritable, "ow", "OTHER_WRITABLE"),
            (Indicator::Sticky, "st", "STICKY"),
            (Indicator::Capability, "ca", "CAPABILITY"),
            (Indicator::MultiHardlink, "mh", "MULTIHARDLINK"),
            (Indicator::Reset, "rs", "RESET"),
            (Indicator::LeftCode, "lc", "LEFTCODE"),
            (Indicator::RightCode, "rc", "RIGHTCODE"),
            (Indicator::EndCode, "ec", "ENDCODE"),
        ];
        pub fn key(&self) -> &'static str {
            Self::TABLE.iter().find(|(i, _, _)| i == self).unwrap().1
        }
        pub fn keyword(&self) -> &'static str {
            Self::TABLE.iter().find(|(i, _, _)| i == self).unwrap().2
        }
        pub fn from_key(key: &str) -> Option<Self> {
            Self::TABLE
                .iter()
                .find(|(_, k, _)| *k == key)
                .map(|(i, _, _)| *i)
        }
        fn from_keyword(word: &str) -> Option<Self> {
            Self::TABLE
                .iter()
                .find(|(_, _, k)| *k == word)
                .map(|(i, _, _)| *i)
        }
    }

    /// Validate an SGR parameter string: `;`-separated decimal parameters, each a known SGR code,
    /// with `38`/`48`/`58` colour forms (`;5;n`, `;2;r;g;b`, colon forms refused here — GNU ls does
    /// not emit them) range-checked. The empty string is valid (GNU treats it as "no colour").
    pub fn valid_sgr(value: &str) -> bool {
        if value.is_empty() {
            return true;
        }
        if value.len() > 64 {
            return false;
        }
        let mut parts = value.split(';');
        let mut count = 0usize;
        while let Some(part) = parts.next() {
            count += 1;
            // Canonical digits only: "+31" parses as u32
            // but ESC[+31m is not SGR (proof23).
            if count > 24
                || part.is_empty()
                || part.len() > 3
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(n) = part.parse::<u32>() else {
                return false;
            };
            match n {
                0..=9
                | 21..=29
                | 30..=37
                | 39
                | 40..=47
                | 49
                | 51..=55
                | 59
                | 73..=75
                | 90..=97
                | 100..=107 => {}
                // Sub-parameters are canonical digits too
                // (proof24): "+5" parses as u32 but
                // ESC[38;5;+5m is not SGR.
                38 | 48 | 58 => match parts.next() {
                    Some("5") => match parts.next() {
                        Some(p)
                            if p.len() <= 3
                                && p.bytes().all(|b| b.is_ascii_digit())
                                && p.parse::<u32>().is_ok_and(|v| v <= 255) => {}
                        _ => return false,
                    },
                    Some("2") => {
                        for _ in 0..3 {
                            match parts.next() {
                                Some(p)
                                    if p.len() <= 3
                                        && p.bytes().all(|b| b.is_ascii_digit())
                                        && p.parse::<u32>().is_ok_and(|v| v <= 255) => {}
                                _ => return false,
                            }
                        }
                    }
                    _ => return false,
                },
                _ => return false,
            }
        }
        true
    }

    /// A parsed `LS_COLORS` value.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct LsColors {
        indicators: Vec<(Indicator, String)>,
        /// `(suffix-pattern, sgr)` in source order; the pattern is stored without its leading `*`.
        patterns: Vec<(String, String)>,
        /// Entries refused (bad SGR, bad key, over caps).
        pub refused: usize,
        /// Entries that replaced an earlier entry.
        pub duplicates: usize,
    }

    impl LsColors {
        pub fn parse(input: &str) -> Self {
            let mut out = Self::default();
            if input.len() > MAX_INPUT {
                out.refused += 1;
                return out;
            }
            for entry in input.split(':') {
                if entry.is_empty() {
                    continue;
                }
                if out.indicators.len() + out.patterns.len() >= MAX_ENTRIES {
                    out.refused += 1;
                    continue;
                }
                let Some((key, value)) = entry.split_once('=') else {
                    out.refused += 1;
                    continue;
                };
                if let Some(ind) = Indicator::from_key(key) {
                    let ok = if ind == Indicator::Symlink {
                        value == "target" || valid_sgr(value)
                    } else if ind == Indicator::LeftCode {
                        // lc/rc/ec wrap the SGR; GNU allows raw
                        // escape text there, which is an
                        // injection channel (`lc=ESC]52;c;?ESC\\`
                        // emits a clipboard query around every
                        // filename). Only the conventional forms
                        // survive: lc is ESC or ESC[, rc one
                        // final byte, ec a whole SGR sequence
                        // (proof round 6).
                        matches!(value, "\u{1b}" | "\u{1b}[")
                    } else if ind == Indicator::RightCode {
                        value.len() == 1 && value.bytes().all(|b| (0x40..=0x7e).contains(&b))
                    } else if ind == Indicator::EndCode {
                        value.is_empty()
                            || value
                                .strip_prefix("\u{1b}[")
                                .and_then(|rest| rest.strip_suffix('m'))
                                .is_some_and(valid_sgr)
                    } else {
                        valid_sgr(value)
                    };
                    if !ok {
                        out.refused += 1;
                        continue;
                    }
                    out.set_indicator(ind, value.to_string());
                } else if let Some(suffix) = key.strip_prefix('*') {
                    if suffix.is_empty()
                        || suffix.len() > MAX_PATTERN
                        || suffix.contains(['*', '?', '[', ']', '/', '='])
                        || suffix.bytes().any(|b| b < 0x20 || b == 0x7f)
                        || !valid_sgr(value)
                    {
                        out.refused += 1;
                        continue;
                    }
                    if let Some(slot) = out.patterns.iter_mut().find(|(p, _)| p == suffix) {
                        slot.1 = value.to_string();
                        out.duplicates += 1;
                    } else {
                        out.patterns.push((suffix.to_string(), value.to_string()));
                    }
                } else {
                    out.refused += 1;
                }
            }
            out
        }

        fn set_indicator(&mut self, ind: Indicator, value: String) {
            if let Some(slot) = self.indicators.iter_mut().find(|(i, _)| *i == ind) {
                slot.1 = value;
                self.duplicates += 1;
            } else {
                self.indicators.push((ind, value));
            }
        }

        pub fn indicator(&self, ind: Indicator) -> Option<&str> {
            self.indicators
                .iter()
                .find(|(i, _)| *i == ind)
                .map(|(_, v)| v.as_str())
        }

        pub fn pattern_count(&self) -> usize {
            self.patterns.len()
        }

        /// SGR for a filename pattern: the *longest* matching suffix wins (so `*.tar.gz` beats
        /// `*.gz`), matching is case-insensitive as in GNU ls, and a pattern only matches if the
        /// name is longer than the suffix's extension part is not required — `*.tar` matches the
        /// name `.tar` too, as GNU does.
        pub fn pattern_sgr(&self, name: &str) -> Option<&str> {
            let lower = name.to_ascii_lowercase();
            self.patterns
                .iter()
                .filter(|(suffix, _)| lower.ends_with(&suffix.to_ascii_lowercase()))
                .max_by_key(|(suffix, _)| suffix.len())
                .map(|(_, v)| v.as_str())
        }

        /// Canonical re-encode: indicators in table order, then patterns sorted by suffix,
        /// colon-joined.
        pub fn encode(&self) -> String {
            let mut parts: Vec<String> = Vec::new();
            for (ind, _, _) in Indicator::TABLE {
                if let Some(v) = self.indicator(ind) {
                    parts.push(format!("{}={}", ind.key(), v));
                }
            }
            let mut pats: Vec<&(String, String)> = self.patterns.iter().collect();
            pats.sort_by(|a, b| a.0.cmp(&b.0));
            for (suffix, v) in pats {
                parts.push(format!("*{}={}", suffix, v));
            }
            parts.join(":")
        }

        /// Wrap an SGR value in the left/right codes (`lc`/`rc`, default `ESC[` … `m`).
        pub fn escape(&self, sgr: &str) -> String {
            // Never wrap unvalidated caller text (proof23):
            // a non-SGR value falls back to reset.
            let sgr = if valid_sgr(sgr) { sgr } else { "0" };
            let lc = self.indicator(Indicator::LeftCode).unwrap_or("\x1b[");
            let rc = self.indicator(Indicator::RightCode).unwrap_or("m");
            format!("{lc}{sgr}{rc}")
        }

        /// The reset sequence (`ec`, else `lc`+`rs`+`rc`, else `ESC[0m`).
        pub fn reset_escape(&self) -> String {
            if let Some(ec) = self.indicator(Indicator::EndCode) {
                return ec.to_string();
            }
            self.escape(self.indicator(Indicator::Reset).unwrap_or("0"))
        }

        pub fn summary(&self) -> String {
            format!(
                "ls-colors indicators={} patterns={} refused={} duplicates={}",
                self.indicators.len(),
                self.patterns.len(),
                self.refused,
                self.duplicates
            )
        }
    }

    /// The GNU default palette (what `dircolors -p` prints, compiled), enough of it to be a useful
    /// fallback.
    pub fn default_ls_colors() -> LsColors {
        LsColors::parse(
            "rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:\
             cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=30;41:tw=30;42:\
             ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.zip=01;31:\
             *.gz=01;31:*.jpg=01;35:*.png=01;35:*.gif=01;35:*.mp3=00;36:\
             *.ogg=00;36:*.wav=00;36",
        )
    }

    /// What kind of filesystem object a name refers to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileKind {
        Regular,
        Directory,
        Symlink,
        Pipe,
        Socket,
        BlockDevice,
        CharDevice,
        Door,
    }

    /// Facts about one directory entry, as `stat`/`lstat` give.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FileFacts {
        pub name: String,
        pub kind: FileKind,
        /// Permission + special bits (low 12 bits of `st_mode`).
        pub mode: u32,
        /// For a symlink: does the target exist?
        pub target_exists: bool,
        /// For `ln=target`: the target's kind/mode, if known.
        pub target: Option<(FileKind, u32)>,
        pub hardlinks: u64,
        pub has_capability: bool,
    }

    impl FileFacts {
        pub fn regular(name: &str, mode: u32) -> Self {
            Self {
                name: name.to_string(),
                kind: FileKind::Regular,
                mode,
                target_exists: true,
                target: None,
                hardlinks: 1,
                has_capability: false,
            }
        }
    }

    const SETUID: u32 = 0o4000;
    const SETGID: u32 = 0o2000;
    const STICKY: u32 = 0o1000;
    const OTHER_WRITE: u32 = 0o0002;
    const ANY_EXEC: u32 = 0o0111;

    /// Evaluate the SGR for one entry, following GNU ls precedence: orphan/missing symlink first,
    /// then the special kinds, directory sticky/other-writable variants, setuid/setgid/capability,
    /// multi-hardlink, executable, filename pattern, and finally regular/normal. Returns `None`
    /// when the palette says nothing (no colour). `ln=target` colours a symlink as its target.
    pub fn evaluate(colors: &LsColors, facts: &FileFacts) -> Option<String> {
        let ind = |i: Indicator| colors.indicator(i).map(|s| s.to_string());
        match facts.kind {
            FileKind::Symlink => {
                if !facts.target_exists {
                    if let Some(v) = ind(Indicator::Orphan) {
                        return Some(v);
                    }
                    if let Some(v) = ind(Indicator::Missing) {
                        return Some(v);
                    }
                }
                match colors.indicator(Indicator::Symlink) {
                    Some("target") => {
                        if let Some((kind, mode)) = facts.target {
                            let mut target_facts = facts.clone();
                            target_facts.kind = kind;
                            target_facts.mode = mode;
                            target_facts.target = None;
                            return evaluate(colors, &target_facts);
                        }
                        None
                    }
                    Some(v) => Some(v.to_string()),
                    None => None,
                }
            }
            FileKind::Directory => {
                let sticky = facts.mode & STICKY != 0;
                let ow = facts.mode & OTHER_WRITE != 0;
                let choice = match (sticky, ow) {
                    (true, true) => Indicator::StickyOtherWritable,
                    (false, true) => Indicator::OtherWritable,
                    (true, false) => Indicator::Sticky,
                    (false, false) => Indicator::Directory,
                };
                ind(choice).or_else(|| ind(Indicator::Directory))
            }
            FileKind::Pipe => ind(Indicator::Pipe),
            FileKind::Socket => ind(Indicator::Socket),
            FileKind::BlockDevice => ind(Indicator::BlockDevice),
            FileKind::CharDevice => ind(Indicator::CharDevice),
            FileKind::Door => ind(Indicator::Door),
            FileKind::Regular => {
                if facts.mode & SETUID != 0 {
                    if let Some(v) = ind(Indicator::Setuid) {
                        return Some(v);
                    }
                }
                if facts.mode & SETGID != 0 {
                    if let Some(v) = ind(Indicator::Setgid) {
                        return Some(v);
                    }
                }
                if facts.has_capability {
                    if let Some(v) = ind(Indicator::Capability) {
                        return Some(v);
                    }
                }
                if facts.hardlinks > 1 {
                    if let Some(v) = ind(Indicator::MultiHardlink) {
                        // GNU: mh only wins when it is not the
                        // default "00" *and* no pattern matches;
                        // modelled as: pattern beats mh.
                        if colors.pattern_sgr(&facts.name).is_none() {
                            return Some(v);
                        }
                    }
                }
                if facts.mode & ANY_EXEC != 0 {
                    if let Some(v) = ind(Indicator::Executable) {
                        return Some(v);
                    }
                }
                if let Some(v) = colors.pattern_sgr(&facts.name) {
                    return Some(v.to_string());
                }
                ind(Indicator::File).or_else(|| ind(Indicator::Normal))
            }
        }
    }

    /// One `dircolors` database: conditional sections in source order. Entries before any `TERM`
    /// line apply to every terminal; entries after `TERM pat…` lines apply only when the terminal
    /// name matches one of the patterns since the last non-TERM line.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct DircolorsDb {
        sections: Vec<(Vec<String>, Vec<(String, String)>)>,
        pub refused: usize,
        pub includes: usize,
    }

    /// Simple `*`/`?` glob for TERM patterns (iterative, no backtracking blowup: classic
    /// two-pointer with star retry, bounded by input caps).
    fn term_matches(pattern: &str, term: &str) -> bool {
        let p: Vec<char> = pattern.chars().take(128).collect();
        let t: Vec<char> = term.chars().take(128).collect();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star, mut retry) = (usize::MAX, 0usize);
        while ti < t.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star = pi;
                retry = ti;
                pi += 1;
            } else if star != usize::MAX {
                pi = star + 1;
                retry += 1;
                ti = retry;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }

    impl DircolorsDb {
        /// Parse database text. Unknown keywords, bad SGR and malformed lines are refused and
        /// counted; parsing continues (a database with one bad line still yields its good colours,
        /// as `dircolors` itself warns and carries on).
        pub fn parse(text: &str) -> Self {
            let mut db = Self::default();
            if text.len() > MAX_INPUT {
                db.refused += 1;
                return db;
            }
            let mut current_terms: Vec<String> = Vec::new();
            let mut current: Vec<(String, String)> = Vec::new();
            let mut pending_terms = false;
            let flush =
                |db: &mut Self, terms: &mut Vec<String>, entries: &mut Vec<(String, String)>| {
                    if !entries.is_empty() {
                        db.sections
                            .push((std::mem::take(terms), std::mem::take(entries)));
                    } else {
                        terms.clear();
                    }
                };
            for raw in text.lines().take(16_384) {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                let mut fields = line.split_whitespace();
                let Some(head) = fields.next() else { continue };
                match head {
                    "TERM" => {
                        if !pending_terms {
                            flush(&mut db, &mut current_terms, &mut current);
                            pending_terms = true;
                        }
                        for pat in fields.take(16) {
                            if pat.len() <= 128 && pat.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                                current_terms.push(pat.to_string());
                            } else {
                                db.refused += 1;
                            }
                        }
                    }
                    "COLOR" | "OPTIONS" => {
                        // Legacy switches; accepted, no effect on
                        // the compiled palette.
                        pending_terms = false;
                    }
                    _ => {
                        pending_terms = false;
                        let Some(value) = fields.next() else {
                            db.refused += 1;
                            continue;
                        };
                        if fields.next().is_some() {
                            db.refused += 1;
                            continue;
                        }
                        let key = if let Some(ind) = Indicator::from_keyword(head) {
                            Some(ind.key().to_string())
                        } else if head.starts_with('.') || head.starts_with('*') {
                            let pat = if head.starts_with('.') {
                                format!("*{head}")
                            } else {
                                head.to_string()
                            };
                            if pat.len() <= MAX_PATTERN + 1
                                && !pat[1..].contains(['*', '?', '[', ']', '/', '='])
                            {
                                Some(pat)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        match key {
                            Some(k) if (k == "ln" && value == "target") || valid_sgr(value) => {
                                if current.len() < MAX_ENTRIES {
                                    current.push((k, value.to_string()));
                                } else {
                                    db.refused += 1;
                                }
                            }
                            _ => db.refused += 1,
                        }
                    }
                }
            }
            flush(&mut db, &mut current_terms, &mut current);
            db
        }

        /// Compile for one terminal name: sections whose TERM patterns match (or that are
        /// unconditional) contribute in source order, later entries winning.
        pub fn compile(&self, term: &str) -> LsColors {
            let mut parts: Vec<String> = Vec::new();
            for (terms, entries) in &self.sections {
                if terms.is_empty() || terms.iter().any(|p| term_matches(p, term)) {
                    for (k, v) in entries {
                        parts.push(format!("{k}={v}"));
                    }
                }
            }
            LsColors::parse(&parts.join(":"))
        }

        pub fn summary(&self) -> String {
            format!(
                "dircolors sections={} refused={}",
                self.sections.len(),
                self.refused
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_validate_encode() {
            let c = LsColors::parse("di=01;34:ln=target:*.tar.gz=01;31:*.gz=31:di=34");
            assert_eq!(c.indicator(Indicator::Directory), Some("34"));
            assert_eq!(c.duplicates, 1);
            assert_eq!(c.pattern_sgr("a.TAR.GZ"), Some("01;31"));
            assert_eq!(c.pattern_sgr("a.gz"), Some("31"));
            assert_eq!(c.pattern_sgr("a.zip"), None);
            assert!(c.encode().starts_with("di=34:ln=target:"));
            // Hostile values refused, good entries kept.
            let c = LsColors::parse("di=\x1b[31m:ex=01;32:zz=31:*.tar=999:fi=38;5;300");
            assert_eq!(c.indicator(Indicator::Directory), None);
            assert_eq!(c.indicator(Indicator::Executable), Some("01;32"));
            assert_eq!(c.refused, 4);
            assert!(valid_sgr("38;2;10;20;30;48;5;200;1"));
            assert!(!valid_sgr("38;2;10;20"));
            assert!(!valid_sgr("38;5"));
            assert!(!valid_sgr("1;;31"));
            assert!(valid_sgr(""));
            assert_eq!(default_ls_colors().refused, 0);
        }

        #[test]
        fn evaluate_precedence() {
            let c = default_ls_colors();
            let dir = |mode| {
                let mut f = FileFacts::regular("d", mode);
                f.kind = FileKind::Directory;
                evaluate(&c, &f)
            };
            assert_eq!(dir(0o755).as_deref(), Some("01;34"));
            assert_eq!(dir(0o1777).as_deref(), Some("30;42")); // tw
            assert_eq!(dir(0o0777).as_deref(), Some("34;42")); // ow
            assert_eq!(dir(0o1755).as_deref(), Some("37;44")); // st
                                                               // Setuid beats executable and pattern.
            assert_eq!(
                evaluate(&c, &FileFacts::regular("x.tar", 0o4755)).as_deref(),
                Some("37;41")
            );
            // Executable beats pattern.
            assert_eq!(
                evaluate(&c, &FileFacts::regular("x.tar", 0o755)).as_deref(),
                Some("01;32")
            );
            assert_eq!(
                evaluate(&c, &FileFacts::regular("x.tar", 0o644)).as_deref(),
                Some("01;31")
            );
            // Orphan symlink.
            let mut f = FileFacts::regular("link", 0o777);
            f.kind = FileKind::Symlink;
            f.target_exists = false;
            assert_eq!(evaluate(&c, &f).as_deref(), Some("40;31;01"));
            f.target_exists = true;
            assert_eq!(evaluate(&c, &f).as_deref(), Some("01;36"));
            // ln=target colours as the target.
            let c2 = LsColors::parse("ln=target:di=01;34:ex=01;32");
            f.target = Some((FileKind::Directory, 0o755));
            assert_eq!(evaluate(&c2, &f).as_deref(), Some("01;34"));
            // Capability and hardlinks.
            let mut f = FileFacts::regular("plain", 0o644);
            f.has_capability = true;
            assert_eq!(evaluate(&c, &f).as_deref(), Some("30;41"));
            f.has_capability = false;
            f.hardlinks = 3;
            assert_eq!(evaluate(&c, &f).as_deref(), Some("00"));
            // Escape wrapping.
            assert_eq!(c.escape("01;34"), "\x1b[01;34m");
            assert_eq!(c.reset_escape(), "\x1b[0m");
        }

        #[test]
        fn dircolors_database() {
            let db = DircolorsDb::parse(
                "# comment\n\
                 TERM xterm*\n\
                 TERM screen\n\
                 DIR 01;34\n\
                 .tar 01;31\n\
                 LINK target\n\
                 TERM dumb\n\
                 DIR 31\n\
                 BOGUS 31\n\
                 EXEC not-sgr\n",
            );
            assert_eq!(db.refused, 2);
            let x = db.compile("xterm-256color");
            assert_eq!(x.indicator(Indicator::Directory), Some("01;34"));
            assert_eq!(x.pattern_sgr("a.tar"), Some("01;31"));
            assert_eq!(x.indicator(Indicator::Symlink), Some("target"));
            let dumb = db.compile("dumb");
            assert_eq!(dumb.indicator(Indicator::Directory), Some("31"));
            assert_eq!(dumb.pattern_sgr("a.tar"), None);
            assert!(term_matches("xterm*", "xterm"));
            assert!(term_matches("*-256color", "xterm-256color"));
            assert!(!term_matches("screen", "screen-256color"));
            assert!(term_matches("vt?00", "vt100"));
        }

        #[test]
        fn summary_is_counts_only() {
            assert!(!default_ls_colors().summary().contains("tar"));
        }
    }
}

pub mod shell_expand {
    //! POSIX/bash word expansion: parameters, glob, arithmetic.
    //!
    //! This is the expansion layer a shell applies to a word before it becomes argv — modelled as
    //! pure functions over an explicit environment, because a terminal that offers "expand this
    //! command line" previews, snippet variables or shell-integration rewriting must agree with the
    //! shell or it lies to the user. Nothing here executes anything: command substitution `$(…)`
    //! and backquotes are *refused* (an error, never a guess), arithmetic assignment mutates only
    //! the supplied environment map, and every expansion is capped in output size, nesting depth
    //! and work.
    //!
    //! Deliberate divergences from bash, all in the safe direction: arithmetic overflow is an error
    //! (bash wraps), division/modulo by zero and negative exponents are errors, and `${var:?}`
    //! returns its message as data.

    use std::collections::BTreeMap;

    /// Most characters in one expanded word / value.
    pub const MAX_OUTPUT: usize = 65_536;
    /// Deepest nesting of expansions inside expansions.
    pub const MAX_DEPTH: usize = 16;
    /// Most AST nodes in one arithmetic expression.
    pub const MAX_ARITH_NODES: usize = 512;

    pub type Env = BTreeMap<String, String>;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ExpandError {
        Unterminated,
        BadSubstitution,
        /// `${var:?message}` — message is data for the caller.
        ParameterError(String),
        CommandSubstitutionRefused,
        OutputTooLarge,
        TooDeep,
        Arithmetic(String),
    }

    // ---- Glob matching ------------------------------------------------

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct GlobOptions {
        /// `*`/`?`/classes do not match `/` (FNM_PATHNAME).
        pub pathname: bool,
        /// A leading `.` must be matched explicitly (FNM_PERIOD).
        pub period: bool,
        /// ASCII case-insensitive matching.
        pub case_fold: bool,
        /// Backslash quotes the next pattern character. Off inside parameter-expansion patterns in
        /// some shells; on for pathname globbing.
        pub escape: bool,
    }

    fn class_matches(class: &[char], c: char, fold: bool) -> Option<bool> {
        // class is the content between [ and ], already known to
        // be terminated. Returns None if malformed.
        let mut i = 0usize;
        let negate = matches!(class.first(), Some('!') | Some('^'));
        if negate {
            i = 1;
        }
        let mut matched = false;
        let mut first = true;
        let eq = |a: char, b: char| a == b || (fold && a.eq_ignore_ascii_case(&b));
        while i < class.len() {
            if class[i] == '[' && class.get(i + 1) == Some(&':') {
                // POSIX class [:alpha:] etc.
                let mut j = i + 2;
                while j + 1 < class.len() && !(class[j] == ':' && class[j + 1] == ']') {
                    j += 1;
                }
                if j + 1 >= class.len() {
                    return None;
                }
                let name: String = class[i + 2..j].iter().collect();
                let hit = match name.as_str() {
                    "alpha" => c.is_ascii_alphabetic(),
                    "digit" => c.is_ascii_digit(),
                    "alnum" => c.is_ascii_alphanumeric(),
                    "upper" => c.is_ascii_uppercase(),
                    "lower" => c.is_ascii_lowercase(),
                    "space" => c.is_ascii_whitespace(),
                    "blank" => c == ' ' || c == '\t',
                    "punct" => c.is_ascii_punctuation(),
                    "xdigit" => c.is_ascii_hexdigit(),
                    "cntrl" => c.is_ascii_control(),
                    "print" => (0x20..=0x7e).contains(&(c as u32)),
                    "graph" => (0x21..=0x7e).contains(&(c as u32)),
                    _ => return None,
                };
                matched |= hit;
                i = j + 2;
                first = false;
                continue;
            }
            if class[i] == ']' && first {
                matched |= eq(c, ']');
                i += 1;
                first = false;
                continue;
            }
            first = false;
            if i + 2 < class.len() && class[i + 1] == '-' && class[i + 2] != ']' {
                let (lo, hi) = (class[i], class[i + 2]);
                if lo <= hi && lo <= c && c <= hi {
                    matched = true;
                }
                if fold {
                    let alt = if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    };
                    if lo <= alt && alt <= hi {
                        matched = true;
                    }
                }
                i += 3;
            } else {
                matched |= eq(c, class[i]);
                i += 1;
            }
        }
        Some(matched != negate)
    }

    /// Match `text` against a glob `pattern`. Iterative DP over pattern tokens; work is bounded by
    /// `tokens × text` with both capped, so a hostile pattern like `*a*a*a*a*b` cannot backtrack
    /// exponentially.
    pub fn glob_match(pattern: &str, text: &str, opts: GlobOptions) -> bool {
        if pattern.len() > 4_096 || text.len() > MAX_OUTPUT {
            return false;
        }
        #[derive(Clone)]
        enum Tok {
            Star,
            Quest,
            Lit(char),
            Class(Vec<char>),
        }
        let pchars: Vec<char> = pattern.chars().collect();
        let mut toks: Vec<Tok> = Vec::new();
        let mut i = 0usize;
        while i < pchars.len() {
            match pchars[i] {
                '*' => {
                    if !matches!(toks.last(), Some(Tok::Star)) {
                        toks.push(Tok::Star);
                    }
                    i += 1;
                }
                '?' => {
                    toks.push(Tok::Quest);
                    i += 1;
                }
                '\\' if opts.escape && i + 1 < pchars.len() => {
                    toks.push(Tok::Lit(pchars[i + 1]));
                    i += 2;
                }
                '[' => {
                    // Find closing ], allowing ] as first char and
                    // [:class:] inside.
                    let mut j = i + 1;
                    if matches!(pchars.get(j), Some('!') | Some('^')) {
                        j += 1;
                    }
                    if pchars.get(j) == Some(&']') {
                        j += 1;
                    }
                    let mut closed = None;
                    while j < pchars.len() {
                        if pchars[j] == '[' && pchars.get(j + 1) == Some(&':') {
                            let mut k = j + 2;
                            while k + 1 < pchars.len()
                                && !(pchars[k] == ':' && pchars[k + 1] == ']')
                            {
                                k += 1;
                            }
                            if k + 1 < pchars.len() {
                                j = k + 2;
                                continue;
                            }
                            break;
                        }
                        if pchars[j] == ']' {
                            closed = Some(j);
                            break;
                        }
                        j += 1;
                    }
                    match closed {
                        Some(end) if end > i + 1 => {
                            toks.push(Tok::Class(pchars[i + 1..end].to_vec()));
                            i = end + 1;
                        }
                        _ => {
                            toks.push(Tok::Lit('['));
                            i += 1;
                        }
                    }
                }
                c => {
                    toks.push(Tok::Lit(c));
                    i += 1;
                }
            }
        }
        let tchars: Vec<char> = text.chars().collect();
        if opts.period && tchars.first() == Some(&'.') {
            match toks.first() {
                Some(Tok::Lit('.')) => {}
                _ => return false,
            }
        }
        // DP: dp[t] = prefix of text of length t matches tokens so far.
        let mut dp = vec![false; tchars.len() + 1];
        dp[0] = true;
        for tok in &toks {
            let mut next = vec![false; tchars.len() + 1];
            match tok {
                Tok::Star => {
                    let mut reachable = false;
                    for t in 0..=tchars.len() {
                        if dp[t] {
                            reachable = true;
                        }
                        if reachable {
                            next[t] = true;
                        }
                        if t < tchars.len() && opts.pathname && tchars[t] == '/' {
                            reachable = false;
                        }
                    }
                }
                Tok::Quest => {
                    for t in 0..tchars.len() {
                        if dp[t] && !(opts.pathname && tchars[t] == '/') {
                            next[t + 1] = true;
                        }
                    }
                }
                Tok::Lit(c) => {
                    for t in 0..tchars.len() {
                        let eq = tchars[t] == *c
                            || (opts.case_fold && tchars[t].eq_ignore_ascii_case(c));
                        if dp[t] && eq {
                            next[t + 1] = true;
                        }
                    }
                }
                Tok::Class(class) => {
                    for t in 0..tchars.len() {
                        if dp[t]
                            && !(opts.pathname && tchars[t] == '/')
                            && class_matches(class, tchars[t], opts.case_fold).unwrap_or(false)
                        {
                            next[t + 1] = true;
                        }
                    }
                }
            }
            dp = next;
        }
        dp[tchars.len()]
    }

    // ---- Parameter expansion ------------------------------------------

    /// Special parameters (`$?`, `$$`, `$#`, `$0`…, `$@`, `$*`).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Specials {
        pub status: i64,
        pub pid: i64,
        pub positional: Vec<String>,
    }

    fn is_name_start(c: char) -> bool {
        c.is_ascii_alphabetic() || c == '_'
    }
    fn is_name_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// Expand `$var`, `${…}` and `$((…))` in `word`. Single quotes suppress expansion, double
    /// quotes allow it (quote characters are removed, as in shell word expansion); backslash quotes
    /// the next character outside single quotes. Command substitution is refused.
    pub fn expand(word: &str, env: &mut Env, specials: &Specials) -> Result<String, ExpandError> {
        if word.len() > MAX_OUTPUT {
            return Err(ExpandError::OutputTooLarge);
        }
        expand_rec(word, env, specials, 0)
    }

    fn expand_rec(
        word: &str,
        env: &mut Env,
        specials: &Specials,
        depth: usize,
    ) -> Result<String, ExpandError> {
        if depth > MAX_DEPTH {
            return Err(ExpandError::TooDeep);
        }
        let chars: Vec<char> = word.chars().collect();
        let mut out = String::new();
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        while i < chars.len() {
            let c = chars[i];
            match quote {
                Some('\'') => {
                    if c == '\'' {
                        quote = None;
                    } else {
                        out.push(c);
                    }
                    i += 1;
                }
                _ => match c {
                    '\'' if quote.is_none() => {
                        quote = Some('\'');
                        i += 1;
                    }
                    '"' => {
                        quote = if quote == Some('"') { None } else { Some('"') };
                        i += 1;
                    }
                    '\\' => {
                        if quote == Some('"')
                            && !matches!(chars.get(i + 1), Some('$' | '`' | '"' | '\\' | '\n'))
                        {
                            out.push('\\');
                            i += 1;
                        } else if let Some(&next) = chars.get(i + 1) {
                            if next != '\n' {
                                out.push(next);
                            }
                            i += 2;
                        } else {
                            out.push('\\');
                            i += 1;
                        }
                    }
                    '`' => return Err(ExpandError::CommandSubstitutionRefused),
                    '$' => {
                        let (text, consumed) = expand_dollar(&chars[i..], env, specials, depth)?;
                        out.push_str(&text);
                        i += consumed;
                    }
                    _ => {
                        out.push(c);
                        i += 1;
                    }
                },
            }
            if out.len() > MAX_OUTPUT {
                return Err(ExpandError::OutputTooLarge);
            }
        }
        if quote.is_some() {
            return Err(ExpandError::Unterminated);
        }
        Ok(out)
    }

    /// Expand one `$…` at the start of `chars`; returns the replacement text and characters
    /// consumed.
    fn expand_dollar(
        chars: &[char],
        env: &mut Env,
        specials: &Specials,
        depth: usize,
    ) -> Result<(String, usize), ExpandError> {
        match chars.get(1) {
            None => Ok(("$".to_string(), 1)),
            Some('(') => {
                if chars.get(2) == Some(&'(') {
                    // Arithmetic: find matching )) accounting for
                    // nested parentheses.
                    let mut nest = 0i32;
                    let mut j = 3usize;
                    let end = loop {
                        if j >= chars.len() {
                            return Err(ExpandError::Unterminated);
                        }
                        match chars[j] {
                            '(' => nest += 1,
                            ')' => {
                                if nest == 0 {
                                    if chars.get(j + 1) == Some(&')') {
                                        break j;
                                    }
                                    return Err(ExpandError::BadSubstitution);
                                }
                                nest -= 1;
                            }
                            _ => {}
                        }
                        j += 1;
                    };
                    let expr: String = chars[3..end].iter().collect();
                    let value = eval_arithmetic(&expr, env, depth)?;
                    Ok((value.to_string(), end + 2))
                } else {
                    Err(ExpandError::CommandSubstitutionRefused)
                }
            }
            Some('{') => {
                // Find matching } with nesting.
                let mut nest = 0i32;
                let mut j = 1usize;
                let end = loop {
                    if j >= chars.len() {
                        return Err(ExpandError::Unterminated);
                    }
                    match chars[j] {
                        '{' => nest += 1,
                        '}' => {
                            nest -= 1;
                            if nest == 0 {
                                break j;
                            }
                        }
                        '\\' => j += 1,
                        _ => {}
                    }
                    j += 1;
                };
                let inner: String = chars[2..end].iter().collect();
                let value = expand_braced(&inner, env, specials, depth)?;
                Ok((value, end + 1))
            }
            Some(&c) if is_name_start(c) => {
                let mut j = 1usize;
                while j < chars.len() && is_name_char(chars[j]) {
                    j += 1;
                }
                let name: String = chars[1..j].iter().collect();
                Ok((env.get(&name).cloned().unwrap_or_default(), j))
            }
            Some(&c) if c.is_ascii_digit() => {
                let idx = c as usize - '0' as usize;
                let value = if idx == 0 {
                    specials.positional.first().cloned().unwrap_or_default()
                } else {
                    specials.positional.get(idx).cloned().unwrap_or_default()
                };
                Ok((value, 2))
            }
            Some(&c) => {
                let value = match c {
                    '?' => specials.status.to_string(),
                    '$' => specials.pid.to_string(),
                    '#' => specials.positional.len().saturating_sub(1).to_string(),
                    '@' | '*' => specials.positional[1.min(specials.positional.len())..].join(" "),
                    '-' | '!' | '_' => String::new(),
                    _ => return Ok(("$".to_string(), 1)),
                };
                Ok((value, 2))
            }
        }
    }

    fn lookup<'a>(name: &str, env: &'a Env, specials: &Specials) -> Option<String> {
        match name {
            "?" => Some(specials.status.to_string()),
            "$" => Some(specials.pid.to_string()),
            "#" => Some(specials.positional.len().saturating_sub(1).to_string()),
            "@" | "*" => Some(specials.positional[1.min(specials.positional.len())..].join(" ")),
            _ if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) => {
                let idx: usize = name.parse().ok()?;
                specials.positional.get(idx).cloned()
            }
            _ => env.get(name).cloned(),
        }
    }

    fn expand_braced(
        inner: &str,
        env: &mut Env,
        specials: &Specials,
        depth: usize,
    ) -> Result<String, ExpandError> {
        if inner.is_empty() || inner.len() > 8_192 {
            return Err(ExpandError::BadSubstitution);
        }
        // ${#var} length, ${#} / ${#@} count.
        if let Some(rest) = inner.strip_prefix('#') {
            if rest.is_empty() || rest == "@" || rest == "*" {
                return Ok(specials.positional.len().saturating_sub(1).to_string());
            }
            if rest.chars().all(is_name_char) && !rest.is_empty() {
                let value = lookup(rest, env, specials).unwrap_or_default();
                return Ok(value.chars().count().to_string());
            }
        }
        // Name: identifier, digits, or one special char.
        let chars: Vec<char> = inner.chars().collect();
        let name_len = if is_name_start(chars[0]) {
            chars.iter().take_while(|&&c| is_name_char(c)).count()
        } else if chars[0].is_ascii_digit() {
            chars.iter().take_while(|c| c.is_ascii_digit()).count()
        } else if "?$#@*-!_".contains(chars[0]) {
            1
        } else {
            return Err(ExpandError::BadSubstitution);
        };
        let name: String = chars[..name_len].iter().collect();
        let rest: String = chars[name_len..].iter().collect();
        if rest.is_empty() {
            return Ok(lookup(&name, env, specials).unwrap_or_default());
        }
        let value = lookup(&name, env, specials);
        let set = value.is_some();
        let value = value.unwrap_or_default();

        // Default/assign/error/alternate: [':'] ('-'|'='|'?'|'+') word
        let (colon, op, word) = if let Some(w) = rest.strip_prefix(":-") {
            (true, '-', w)
        } else if let Some(w) = rest.strip_prefix(":=") {
            (true, '=', w)
        } else if let Some(w) = rest.strip_prefix(":?") {
            (true, '?', w)
        } else if let Some(w) = rest.strip_prefix(":+") {
            (true, '+', w)
        } else if let Some(w) = rest.strip_prefix('-') {
            (false, '-', w)
        } else if let Some(w) = rest.strip_prefix('=') {
            (false, '=', w)
        } else if let Some(w) = rest.strip_prefix('?') {
            (false, '?', w)
        } else if let Some(w) = rest.strip_prefix('+') {
            (false, '+', w)
        } else {
            (false, '\0', "")
        };
        if op != '\0' {
            let empty = !set || (colon && value.is_empty());
            return match op {
                '-' => {
                    if empty {
                        expand_rec(word, env, specials, depth + 1)
                    } else {
                        Ok(value)
                    }
                }
                '=' => {
                    if empty {
                        if !name.chars().all(is_name_char) || name.is_empty() {
                            return Err(ExpandError::BadSubstitution);
                        }
                        let new = expand_rec(word, env, specials, depth + 1)?;
                        if env.len() < 4_096 || env.contains_key(&name) {
                            env.insert(name, new.clone());
                        }
                        Ok(new)
                    } else {
                        Ok(value)
                    }
                }
                '?' => {
                    if empty {
                        let msg = if word.is_empty() {
                            format!("{name}: parameter null or not set")
                        } else {
                            expand_rec(word, env, specials, depth + 1)?
                        };
                        Err(ExpandError::ParameterError(msg.chars().take(512).collect()))
                    } else {
                        Ok(value)
                    }
                }
                '+' => {
                    if empty {
                        Ok(String::new())
                    } else {
                        expand_rec(word, env, specials, depth + 1)
                    }
                }
                _ => unreachable!(),
            };
        }

        // Trimming: # ## % %%
        for (prefix, longest, from_start) in [
            ("##", true, true),
            ("#", false, true),
            ("%%", true, false),
            ("%", false, false),
        ] {
            if let Some(pat) = rest.strip_prefix(prefix) {
                let pat = expand_rec(pat, env, specials, depth + 1)?;
                return trim_pattern(&value, &pat, longest, from_start);
            }
        }

        // Substring: :offset[:length]; negative offset needs a
        // space or parentheses to disambiguate from :-.
        if let Some(spec) = rest.strip_prefix(':') {
            return substring(&value, spec, env, depth);
        }

        // Pattern substitution: /pat/rep, //pat/rep, /#pat/rep, /%pat/rep
        if let Some(spec) = rest.strip_prefix('/') {
            return substitute(&value, spec, env, specials, depth);
        }

        // Case modification: ^ ^^ , ,, with optional pattern.
        for (prefix, upper, all) in [
            ("^^", true, true),
            ("^", true, false),
            (",,", false, true),
            (",", false, false),
        ] {
            if let Some(pat) = rest.strip_prefix(prefix) {
                let pat = if pat.is_empty() {
                    "?".to_string()
                } else {
                    expand_rec(pat, env, specials, depth + 1)?
                };
                let mut out = String::new();
                for (idx, c) in value.chars().enumerate() {
                    if (all || idx == 0) && glob_match(&pat, &c.to_string(), GlobOptions::default())
                    {
                        if upper {
                            out.extend(c.to_uppercase());
                        } else {
                            out.extend(c.to_lowercase());
                        }
                    } else {
                        out.push(c);
                    }
                }
                return Ok(out);
            }
        }

        // ${var@Q} etc.
        if let Some(op) = rest.strip_prefix('@') {
            return match op {
                "Q" => Ok(shell_quote(&value)),
                _ => Err(ExpandError::BadSubstitution),
            };
        }

        Err(ExpandError::BadSubstitution)
    }

    /// True when `pat` has no unescaped glob metacharacters, so
    /// it can be matched literally in linear time.
    fn glob_is_literal(pat: &str) -> bool {
        let mut escaped = false;
        for c in pat.chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if matches!(c, '*' | '?' | '[') {
                return false;
            }
        }
        true
    }

    fn unescape_glob(pat: &str) -> String {
        let mut out = String::with_capacity(pat.len());
        let mut escaped = false;
        for c in pat.chars() {
            if escaped {
                out.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                out.push(c);
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    }

    /// Longest value a glob (non-literal) trim/substitute will
    /// scan. The naive piece-by-piece glob_match is O(n^2) or
    /// worse in copied substrings; past this the expansion is
    /// refused rather than burning unbounded work (the module
    /// promises capped work). Literal patterns stay linear and
    /// are not subject to this cap.
    const MAX_GLOB_PATTERN_VALUE: usize = 2048;

    fn trim_pattern(
        value: &str,
        pat: &str,
        longest: bool,
        from_start: bool,
    ) -> Result<String, ExpandError> {
        if glob_is_literal(pat) {
            let lit = unescape_glob(pat);
            let out = if from_start {
                value.strip_prefix(&lit).unwrap_or(value)
            } else {
                value.strip_suffix(&lit).unwrap_or(value)
            };
            return Ok(out.to_string());
        }
        if value.chars().count() > MAX_GLOB_PATTERN_VALUE {
            return Err(ExpandError::OutputTooLarge);
        }
        let chars: Vec<char> = value.chars().collect();
        let opts = GlobOptions {
            escape: true,
            ..Default::default()
        };
        let mut best: Option<usize> = None;
        for cut in 0..=chars.len() {
            let piece: String = if from_start {
                chars[..cut].iter().collect()
            } else {
                chars[chars.len() - cut..].iter().collect()
            };
            if glob_match(pat, &piece, opts) {
                best = Some(cut);
                if !longest {
                    break;
                }
            }
        }
        Ok(match best {
            None => value.to_string(),
            Some(cut) if from_start => chars[cut..].iter().collect(),
            Some(cut) => chars[..chars.len() - cut].iter().collect(),
        })
    }

    fn substring(
        value: &str,
        spec: &str,
        env: &mut Env,
        depth: usize,
    ) -> Result<String, ExpandError> {
        // Split on the last top-level ':' that separates length;
        // offset/length are arithmetic expressions.
        let (offset_s, length_s) = match spec.rsplit_once(':') {
            Some((a, b)) if !a.is_empty() && !b.is_empty() => (a, Some(b)),
            _ => (spec, None),
        };
        let offset = eval_arithmetic(offset_s.trim(), env, depth + 1)?;
        let chars: Vec<char> = value.chars().collect();
        let len = chars.len() as i64;
        let start = if offset < 0 {
            len.saturating_add(offset).max(0)
        } else {
            offset.min(len)
        };
        let end = match length_s {
            None => len,
            Some(l) => {
                let l = eval_arithmetic(l.trim(), env, depth + 1)?;
                if l < 0 {
                    len.saturating_add(l).max(start)
                } else {
                    start.saturating_add(l).min(len)
                }
            }
        };
        Ok(chars[start as usize..end as usize].iter().collect())
    }

    fn substitute(
        value: &str,
        spec: &str,
        env: &mut Env,
        specials: &Specials,
        depth: usize,
    ) -> Result<String, ExpandError> {
        let (global, anchor_start, anchor_end, spec) = if let Some(s) = spec.strip_prefix('/') {
            (true, false, false, s)
        } else if let Some(s) = spec.strip_prefix('#') {
            (false, true, false, s)
        } else if let Some(s) = spec.strip_prefix('%') {
            (false, false, true, s)
        } else {
            (false, false, false, spec)
        };
        // Split pat/rep on first unescaped '/'.
        let mut split = None;
        let mut prev_backslash = false;
        for (i, c) in spec.char_indices() {
            if c == '/' && !prev_backslash {
                split = Some(i);
                break;
            }
            prev_backslash = c == '\\' && !prev_backslash;
        }
        let (pat_raw, rep_raw) = match split {
            Some(i) => (&spec[..i], &spec[i + 1..]),
            None => (spec, ""),
        };
        let pat = expand_rec(&pat_raw.replace("\\/", "/"), env, specials, depth + 1)?;
        let rep = expand_rec(rep_raw, env, specials, depth + 1)?;
        if pat.is_empty() {
            return Err(ExpandError::BadSubstitution);
        }
        if glob_is_literal(&pat) {
            let lit = unescape_glob(&pat);
            if lit.is_empty() {
                return Err(ExpandError::BadSubstitution);
            }
            let out = if anchor_start {
                match value.strip_prefix(&lit) {
                    Some(rest) => format!("{rep}{rest}"),
                    None => value.to_string(),
                }
            } else if anchor_end {
                match value.strip_suffix(&lit) {
                    Some(rest) => format!("{rest}{rep}"),
                    None => value.to_string(),
                }
            } else if global {
                value.replace(&lit, &rep)
            } else {
                value.replacen(&lit, &rep, 1)
            };
            if out.len() > MAX_OUTPUT {
                return Err(ExpandError::OutputTooLarge);
            }
            return Ok(out);
        }
        if value.chars().count() > MAX_GLOB_PATTERN_VALUE {
            return Err(ExpandError::OutputTooLarge);
        }
        let opts = GlobOptions {
            escape: true,
            ..Default::default()
        };
        let chars: Vec<char> = value.chars().collect();
        let mut out = String::new();
        let mut i = 0usize;
        let mut replaced = false;
        while i <= chars.len() {
            // Longest match starting at i (bash uses longest).
            let mut match_len: Option<usize> = None;
            if (!anchor_start || i == 0) && (global || !replaced) {
                for end in i..=chars.len() {
                    if anchor_end && end != chars.len() {
                        continue;
                    }
                    let piece: String = chars[i..end].iter().collect();
                    if glob_match(&pat, &piece, opts) {
                        match_len = Some(end - i);
                    }
                }
            }
            match match_len {
                Some(0) => {
                    // Empty match: emit replacement, advance one
                    // char to guarantee progress.
                    out.push_str(&rep);
                    replaced = true;
                    if i < chars.len() {
                        out.push(chars[i]);
                    }
                    i += 1;
                }
                Some(n) => {
                    out.push_str(&rep);
                    replaced = true;
                    i += n;
                }
                None => {
                    if i < chars.len() {
                        out.push(chars[i]);
                    }
                    i += 1;
                }
            }
            if out.len() > MAX_OUTPUT {
                return Err(ExpandError::OutputTooLarge);
            }
        }
        Ok(out)
    }

    /// Single-quote a string for safe shell reuse (`${var@Q}`).
    pub fn shell_quote(value: &str) -> String {
        if value.is_empty() {
            return "''".to_string();
        }
        if value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&b))
        {
            return value.to_string();
        }
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    // ---- Arithmetic ---------------------------------------------------

    #[derive(Debug, Clone, PartialEq)]
    enum Expr {
        Num(i64),
        Var(String),
        Unary(&'static str, Box<Expr>),
        Binary(&'static str, Box<Expr>, Box<Expr>),
        Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
        Assign(String, &'static str, Box<Expr>),
        PreInc(String, i64),
        PostInc(String, i64),
    }

    struct ArithParser<'a> {
        chars: Vec<char>,
        pos: usize,
        nodes: usize,
        env_names: &'a Env,
    }

    impl<'a> ArithParser<'a> {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }
        fn skip_ws(&mut self) {
            while matches!(self.peek(), Some(c) if c.is_whitespace()) {
                self.pos += 1;
            }
        }
        fn eat(&mut self, s: &str) -> bool {
            self.skip_ws();
            let want: Vec<char> = s.chars().collect();
            if self.chars[self.pos..].starts_with(&want) {
                self.pos += want.len();
                true
            } else {
                false
            }
        }
        fn node(&mut self) -> Result<(), ExpandError> {
            self.nodes += 1;
            if self.nodes > MAX_ARITH_NODES {
                return Err(ExpandError::Arithmetic("expression too large".into()));
            }
            Ok(())
        }

        fn parse_expr(&mut self) -> Result<Expr, ExpandError> {
            // Comma operator, lowest precedence.
            let mut lhs = self.parse_assign()?;
            while self.eat(",") {
                self.node()?;
                let rhs = self.parse_assign()?;
                lhs = Expr::Binary(",", Box::new(lhs), Box::new(rhs));
            }
            Ok(lhs)
        }

        fn parse_assign(&mut self) -> Result<Expr, ExpandError> {
            self.skip_ws();
            let save = self.pos;
            if let Some(name) = self.try_name() {
                for op in [
                    "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "=",
                ] {
                    // `==` is comparison, not assignment.
                    if op == "=" && self.chars[self.pos..].starts_with(&['=', '=']) {
                        break;
                    }
                    if self.eat(op) {
                        self.node()?;
                        let rhs = self.parse_assign()?;
                        return Ok(Expr::Assign(name, op, Box::new(rhs)));
                    }
                }
            }
            self.pos = save;
            let cond = self.parse_binary(1)?;
            if self.eat("?") {
                self.node()?;
                let then = self.parse_expr()?;
                if !self.eat(":") {
                    return Err(ExpandError::Arithmetic("expected : in ?:".into()));
                }
                let els = self.parse_assign()?;
                return Ok(Expr::Ternary(Box::new(cond), Box::new(then), Box::new(els)));
            }
            Ok(cond)
        }

        fn try_name(&mut self) -> Option<String> {
            self.skip_ws();
            let start = self.pos;
            match self.peek() {
                Some(c) if is_name_start(c) => {
                    while matches!(self.peek(), Some(c) if is_name_char(c)) {
                        self.pos += 1;
                    }
                    Some(self.chars[start..self.pos].iter().collect())
                }
                _ => None,
            }
        }

        fn binary_op(&mut self, min_prec: u8) -> Option<(&'static str, u8)> {
            self.skip_ws();
            // Longest operators first.
            const OPS: [(&str, u8); 20] = [
                ("**", 14),
                ("<<", 11),
                (">>", 11),
                ("<=", 10),
                (">=", 10),
                ("==", 9),
                ("!=", 9),
                ("&&", 5),
                ("||", 4),
                ("*", 13),
                ("/", 13),
                ("%", 13),
                ("+", 12),
                ("-", 12),
                ("<", 10),
                (">", 10),
                ("&", 8),
                ("^", 7),
                ("|", 6),
                (",", 0),
            ];
            for (op, prec) in OPS {
                if prec < min_prec {
                    continue;
                }
                let want: Vec<char> = op.chars().collect();
                if self.chars[self.pos..].starts_with(&want) {
                    // Don't consume `&` of `&&`, `|` of `||`, etc.:
                    // longest-first ordering already handles it.
                    self.pos += want.len();
                    return Some((op, prec));
                }
            }
            None
        }

        fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, ExpandError> {
            let mut lhs = self.parse_unary()?;
            loop {
                let save = self.pos;
                let Some((op, prec)) = self.binary_op(min_prec) else {
                    self.pos = save;
                    break;
                };
                self.node()?;
                // ** is right-associative.
                let rhs = if op == "**" {
                    self.parse_binary(prec)?
                } else {
                    self.parse_binary(prec + 1)?
                };
                lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
            }
            Ok(lhs)
        }

        fn parse_unary(&mut self) -> Result<Expr, ExpandError> {
            self.skip_ws();
            for (op, delta) in [("++", 1i64), ("--", -1i64)] {
                if self.eat(op) {
                    let name = self
                        .try_name()
                        .ok_or_else(|| ExpandError::Arithmetic("++/-- needs a name".into()))?;
                    self.node()?;
                    return Ok(Expr::PreInc(name, delta));
                }
            }
            for op in ["-", "+", "!", "~"] {
                if self.eat(op) {
                    self.node()?;
                    let inner = self.parse_unary()?;
                    return Ok(Expr::Unary(op, Box::new(inner)));
                }
            }
            self.parse_postfix()
        }

        fn parse_postfix(&mut self) -> Result<Expr, ExpandError> {
            let atom = self.parse_atom()?;
            if let Expr::Var(name) = &atom {
                for (op, delta) in [("++", 1i64), ("--", -1i64)] {
                    if self.eat(op) {
                        self.node()?;
                        return Ok(Expr::PostInc(name.clone(), delta));
                    }
                }
            }
            Ok(atom)
        }

        fn parse_atom(&mut self) -> Result<Expr, ExpandError> {
            self.skip_ws();
            self.node()?;
            match self.peek() {
                Some('(') => {
                    self.pos += 1;
                    let inner = self.parse_expr()?;
                    if !self.eat(")") {
                        return Err(ExpandError::Arithmetic("expected )".into()));
                    }
                    Ok(inner)
                }
                Some('$') => {
                    // $name inside arithmetic.
                    self.pos += 1;
                    let name = self
                        .try_name()
                        .ok_or_else(|| ExpandError::Arithmetic("bad $name".into()))?;
                    Ok(Expr::Var(name))
                }
                Some(c) if is_name_start(c) => {
                    let name = self.try_name().unwrap();
                    Ok(Expr::Var(name))
                }
                Some(c) if c.is_ascii_digit() => self.parse_number(),
                _ => Err(ExpandError::Arithmetic("expected operand".into())),
            }
        }

        fn parse_number(&mut self) -> Result<Expr, ExpandError> {
            let start = self.pos;
            while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '#' || c == '@' || c == '_')
            {
                self.pos += 1;
            }
            let text: String = self.chars[start..self.pos].iter().collect();
            let _ = self.env_names;
            parse_arith_literal(&text).map(Expr::Num)
        }
    }

    /// Decimal, octal (`0…`), hex (`0x…`) and `base#digits` (base 2–64; digits `0-9a-zA-Z@_` with
    /// values 0–63, where for bases ≤ 36 letters are case-insensitive).
    fn parse_arith_literal(text: &str) -> Result<i64, ExpandError> {
        let err =
            || ExpandError::Arithmetic(format!("bad number: {}", &text[..text.len().min(32)]));
        if let Some((base_s, digits)) = text.split_once('#') {
            let base: u32 = base_s.parse().map_err(|_| err())?;
            if !(2..=64).contains(&base) || digits.is_empty() {
                return Err(err());
            }
            let mut value: i64 = 0;
            for c in digits.chars() {
                let d = match c {
                    '0'..='9' => c as u32 - '0' as u32,
                    'a'..='z' => {
                        if base <= 36 {
                            c as u32 - 'a' as u32 + 10
                        } else {
                            c as u32 - 'a' as u32 + 10
                        }
                    }
                    'A'..='Z' => {
                        if base <= 36 {
                            c as u32 - 'A' as u32 + 10
                        } else {
                            c as u32 - 'A' as u32 + 36
                        }
                    }
                    '@' => 62,
                    '_' => 63,
                    _ => return Err(err()),
                };
                if d >= base {
                    return Err(err());
                }
                value = value
                    .checked_mul(base as i64)
                    .and_then(|v| v.checked_add(d as i64))
                    .ok_or_else(err)?;
            }
            return Ok(value);
        }
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            if hex.is_empty() {
                return Err(err());
            }
            return i64::from_str_radix(hex, 16).map_err(|_| err());
        }
        if text.len() > 1 && text.starts_with('0') {
            return i64::from_str_radix(text, 8).map_err(|_| err());
        }
        text.parse::<i64>().map_err(|_| err())
    }

    /// Evaluate a bash arithmetic expression against `env` (variables default to 0; a variable's
    /// value is itself evaluated as an expression, depth-capped, as bash does).
    pub fn eval_arithmetic(expr: &str, env: &mut Env, depth: usize) -> Result<i64, ExpandError> {
        if expr.len() > 4_096 || depth > MAX_DEPTH {
            return Err(ExpandError::Arithmetic("expression too large/deep".into()));
        }
        let mut parser = ArithParser {
            chars: expr.chars().collect(),
            pos: 0,
            nodes: 0,
            env_names: env,
        };
        let ast = parser.parse_expr()?;
        parser.skip_ws();
        if parser.pos != parser.chars.len() {
            return Err(ExpandError::Arithmetic("trailing characters".into()));
        }
        eval_expr(&ast, env, depth)
    }

    fn var_value(name: &str, env: &mut Env, depth: usize) -> Result<i64, ExpandError> {
        match env.get(name).cloned() {
            None => Ok(0),
            Some(text) => {
                let text = text.trim().to_string();
                if text.is_empty() {
                    Ok(0)
                } else {
                    eval_arithmetic(&text, env, depth + 1)
                }
            }
        }
    }

    fn eval_expr(expr: &Expr, env: &mut Env, depth: usize) -> Result<i64, ExpandError> {
        // Depth budget tied to the AST node cap (proof24):
        // left-associative parsing makes a flat 1+1+… chain
        // a left-deep AST, and MAX_DEPTH+8 refused ordinary
        // 25+-term expressions. Variable re-entry is capped
        // separately in eval_arithmetic.
        if depth > MAX_DEPTH + MAX_ARITH_NODES {
            return Err(ExpandError::TooDeep);
        }
        let arith = |msg: &str| ExpandError::Arithmetic(msg.to_string());
        match expr {
            Expr::Num(n) => Ok(*n),
            Expr::Var(name) => var_value(name, env, depth),
            Expr::Unary(op, inner) => {
                let v = eval_expr(inner, env, depth + 1)?;
                match *op {
                    "-" => v.checked_neg().ok_or_else(|| arith("overflow")),
                    "+" => Ok(v),
                    "!" => Ok((v == 0) as i64),
                    "~" => Ok(!v),
                    _ => Err(arith("bad unary")),
                }
            }
            Expr::PreInc(name, delta) => {
                let v = var_value(name, env, depth)?
                    .checked_add(*delta)
                    .ok_or_else(|| arith("overflow"))?;
                env.insert(name.clone(), v.to_string());
                Ok(v)
            }
            Expr::PostInc(name, delta) => {
                let old = var_value(name, env, depth)?;
                let v = old.checked_add(*delta).ok_or_else(|| arith("overflow"))?;
                env.insert(name.clone(), v.to_string());
                Ok(old)
            }
            Expr::Ternary(cond, then, els) => {
                if eval_expr(cond, env, depth + 1)? != 0 {
                    eval_expr(then, env, depth + 1)
                } else {
                    eval_expr(els, env, depth + 1)
                }
            }
            Expr::Assign(name, op, rhs) => {
                let r = eval_expr(rhs, env, depth + 1)?;
                let value = if *op == "=" {
                    r
                } else {
                    let cur = var_value(name, env, depth)?;
                    apply_binary(&op[..op.len() - 1], cur, r)?
                };
                if env.len() < 4_096 || env.contains_key(name) {
                    env.insert(name.clone(), value.to_string());
                }
                Ok(value)
            }
            Expr::Binary(op, lhs, rhs) => {
                // Short-circuiting operators first: the skipped
                // side's assignments must not happen.
                match *op {
                    "&&" => {
                        if eval_expr(lhs, env, depth + 1)? == 0 {
                            return Ok(0);
                        }
                        return Ok((eval_expr(rhs, env, depth + 1)? != 0) as i64);
                    }
                    "||" => {
                        if eval_expr(lhs, env, depth + 1)? != 0 {
                            return Ok(1);
                        }
                        return Ok((eval_expr(rhs, env, depth + 1)? != 0) as i64);
                    }
                    "," => {
                        eval_expr(lhs, env, depth + 1)?;
                        return eval_expr(rhs, env, depth + 1);
                    }
                    _ => {}
                }
                let a = eval_expr(lhs, env, depth + 1)?;
                let b = eval_expr(rhs, env, depth + 1)?;
                apply_binary(op, a, b)
            }
        }
    }

    fn apply_binary(op: &str, a: i64, b: i64) -> Result<i64, ExpandError> {
        let arith = |msg: &str| ExpandError::Arithmetic(msg.to_string());
        let checked = |v: Option<i64>| v.ok_or_else(|| arith("overflow"));
        Ok(match op {
            "+" => checked(a.checked_add(b))?,
            "-" => checked(a.checked_sub(b))?,
            "*" => checked(a.checked_mul(b))?,
            "/" => {
                if b == 0 {
                    return Err(arith("division by zero"));
                }
                checked(a.checked_div(b))?
            }
            "%" => {
                if b == 0 {
                    return Err(arith("modulo by zero"));
                }
                checked(a.checked_rem(b))?
            }
            "**" => {
                if b < 0 {
                    return Err(arith("negative exponent"));
                }
                if b > 10_000 {
                    return Err(arith("exponent too large"));
                }
                checked(a.checked_pow(b as u32))?
            }
            "<<" => {
                if !(0..64).contains(&b) {
                    return Err(arith("bad shift"));
                }
                // checked_shl only bounds the amount; bits
                // shifted out are overflow like * (proof23).
                let v = a << b;
                if v >> b != a {
                    return Err(arith("overflow"));
                }
                v
            }
            ">>" => {
                if !(0..64).contains(&b) {
                    return Err(arith("bad shift"));
                }
                a >> b
            }
            "<" => (a < b) as i64,
            "<=" => (a <= b) as i64,
            ">" => (a > b) as i64,
            ">=" => (a >= b) as i64,
            "==" => (a == b) as i64,
            "!=" => (a != b) as i64,
            "&" => a & b,
            "^" => a ^ b,
            "|" => a | b,
            _ => return Err(arith("bad operator")),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn env(pairs: &[(&str, &str)]) -> Env {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        }

        #[test]
        fn glob_rules() {
            let g = GlobOptions::default();
            assert!(glob_match("*.tar.gz", "a.tar.gz", g));
            assert!(!glob_match("*.tar.gz", "a.gz", g));
            assert!(glob_match("file?.txt", "file1.txt", g));
            assert!(glob_match("[a-c]x", "bx", g));
            assert!(glob_match("[!a-c]x", "dx", g));
            assert!(glob_match("[]]x", "]x", g));
            assert!(glob_match("[[:alpha:]][[:digit:]]", "a1", g));
            assert!(!glob_match("[[:alpha:]]", "1", g));
            let path = GlobOptions {
                pathname: true,
                ..g
            };
            assert!(!glob_match("*.txt", "a/b.txt", path));
            assert!(glob_match("*/*.txt", "a/b.txt", path));
            let period = GlobOptions { period: true, ..g };
            assert!(!glob_match("*", ".hidden", period));
            assert!(glob_match(".*", ".hidden", period));
            // Hostile pattern: DP, not backtracking.
            assert!(!glob_match("*a*a*a*a*a*a*b", &"a".repeat(200), g));
            assert!(glob_match(
                "*.TXT",
                "a.txt",
                GlobOptions {
                    case_fold: true,
                    ..g
                }
            ));
        }

        #[test]
        fn parameters() {
            let mut e = env(&[("x", "hello world"), ("empty", ""), ("path", "/a/b/c.txt")]);
            let s = Specials {
                status: 3,
                pid: 42,
                positional: vec!["sh".into(), "one".into(), "two".into()],
            };
            let mut run = |w: &str| expand(w, &mut e, &s);
            assert_eq!(run("$x").unwrap(), "hello world");
            assert_eq!(run("${#x}").unwrap(), "11");
            assert_eq!(run("${missing:-def}").unwrap(), "def");
            assert_eq!(run("${empty:-def}").unwrap(), "def");
            assert_eq!(run("${empty-def}").unwrap(), "");
            assert_eq!(run("${x:+yes}").unwrap(), "yes");
            assert_eq!(run("${missing:+yes}").unwrap(), "");
            assert_eq!(run("${path##*/}").unwrap(), "c.txt");
            assert_eq!(run("${path#*/}").unwrap(), "a/b/c.txt");
            assert_eq!(run("${path%.txt}").unwrap(), "/a/b/c");
            assert_eq!(run("${path%%/*}").unwrap(), "");
            assert_eq!(run("${x:6}").unwrap(), "world");
            assert_eq!(run("${x:0:5}").unwrap(), "hello");
            assert_eq!(run("${x: -5}").unwrap(), "world");
            assert_eq!(run("${x/world/there}").unwrap(), "hello there");
            assert_eq!(run("${x//l/L}").unwrap(), "heLLo worLd");
            assert_eq!(run("${x^^}").unwrap(), "HELLO WORLD");
            assert_eq!(run("${x^}").unwrap(), "Hello world");
            assert_eq!(run("$?/$$/$#/$1").unwrap(), "3/42/2/one");
            assert_eq!(run("'${x}'").unwrap(), "${x}");
            assert_eq!(run("\"$x\"").unwrap(), "hello world");
            assert!(matches!(
                run("${missing:?need it}"),
                Err(ExpandError::ParameterError(m)) if m == "need it"
            ));
            assert_eq!(
                run("$(rm -rf /)"),
                Err(ExpandError::CommandSubstitutionRefused)
            );
            assert_eq!(run("${y:=set}").unwrap(), "set");
            assert_eq!(e.get("y").map(|s| s.as_str()), Some("set"));
            assert_eq!(shell_quote("a b"), "'a b'");
            assert_eq!(shell_quote("it's"), "'it'\\''s'");
        }

        #[test]
        fn arithmetic() {
            let mut e = env(&[("a", "3"), ("b", "a+1")]);
            let mut run = |x: &str| eval_arithmetic(x, &mut e, 0);
            assert_eq!(run("1+2*3").unwrap(), 7);
            assert_eq!(run("(1+2)*3").unwrap(), 9);
            assert_eq!(run("2**3**2").unwrap(), 512);
            assert_eq!(run("a+b").unwrap(), 7);
            assert_eq!(run("010 + 0x10 + 2#101").unwrap(), 8 + 16 + 5);
            assert_eq!(run("16#ff").unwrap(), 255);
            assert_eq!(run("1<<4 | 3").unwrap(), 19);
            assert_eq!(run("5>3 ? 10 : 20").unwrap(), 10);
            assert_eq!(run("!0 && ~0 == -1").unwrap(), 1);
            assert_eq!(run("missing + 1").unwrap(), 1);
            // Short-circuit: assignment on skipped side must not run.
            assert_eq!(run("0 && (a = 99)").unwrap(), 0);
            assert_eq!(run("a").unwrap(), 3);
            assert_eq!(run("a += 2").unwrap(), 5);
            assert_eq!(run("a++").unwrap(), 5);
            assert_eq!(run("++a").unwrap(), 7);
            assert!(run("1/0").is_err());
            assert!(run("2**-1").is_err());
            assert!(run("9223372036854775807 + 1").is_err());
            assert!(run("1 << 64").is_err());
            assert!(run("08").is_err());
            // $(( )) through expand.
            let s = Specials::default();
            assert_eq!(expand("$((a * 2))", &mut e, &s).unwrap(), "14");
        }
    }
}

pub mod inputrc {
    //! GNU Readline `inputrc`: variables, bindings, conditionals.
    //!
    //! The file bash/zsh-in-emacs-mode users actually edit: `set editing-mode vi`, `"\C-x\C-r":
    //! re-read-init-file`, `"\M-p": history-search-backward`, macro bindings, `$if mode=vi … $else
    //! … $endif`, `$include other-file`. Bindings are scoped by the keymap in effect where they
    //! appear (`set keymap …` switches it; `editing-mode` sets the default). `$include` is recorded
    //! as a plan and never followed — an inputrc from a dotfiles repo must not make a parser read
    //! arbitrary paths. Diagnostics are collected per line and parsing continues, as Readline
    //! itself does.

    pub const MAX_INPUT: usize = 256 * 1_024;
    pub const MAX_BINDINGS: usize = 2_048;
    pub const MAX_KEY_BYTES: usize = 32;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VarKind {
        Bool,
        Int(i64, i64),
        Enum(&'static [&'static str]),
        Text,
    }

    /// Known `set` variables with their value discipline.
    pub fn variable_kind(name: &str) -> Option<VarKind> {
        use VarKind::*;
        Some(match name {
            "editing-mode" => Enum(&["emacs", "vi"]),
            "keymap" => Enum(&[
                "emacs",
                "emacs-standard",
                "emacs-meta",
                "emacs-ctlx",
                "vi",
                "vi-move",
                "vi-command",
                "vi-insert",
            ]),
            "bell-style" => Enum(&["none", "audible", "visible"]),
            "completion-display-width" => Int(-1, 1_000),
            "completion-prefix-display-length" => Int(0, 1_000),
            "completion-query-items" => Int(-1, 100_000),
            "history-size" => Int(-1, 10_000_000),
            "keyseq-timeout" => Int(0, 60_000),
            "page-completions"
            | "completion-ignore-case"
            | "completion-map-case"
            | "show-all-if-ambiguous"
            | "show-all-if-unmodified"
            | "colored-stats"
            | "colored-completion-prefix"
            | "mark-directories"
            | "mark-symlinked-directories"
            | "mark-modified-lines"
            | "horizontal-scroll-mode"
            | "blink-matching-paren"
            | "revert-all-at-newline"
            | "show-mode-in-prompt"
            | "visible-stats"
            | "menu-complete-display-prefix"
            | "skip-completed-text"
            | "expand-tilde"
            | "history-preserve-point"
            | "enable-bracketed-paste"
            | "enable-keypad"
            | "enable-meta-key"
            | "input-meta"
            | "output-meta"
            | "convert-meta"
            | "meta-flag"
            | "bind-tty-special-chars"
            | "completion-auto-query"
            | "disable-completion"
            | "echo-control-characters"
            | "prefer-visible-bell"
            | "print-completions-horizontally" => Bool,
            "comment-begin" | "vi-ins-mode-string" | "vi-cmd-mode-string" | "emacs-mode-string" => {
                Text
            }
            _ => return None,
        })
    }

    /// Readline function names (the bindable commands). A binding to an unknown name is a
    /// diagnostic, not a silent no-op.
    pub const FUNCTIONS: &[&str] = &[
        "abort",
        "accept-line",
        "alias-expand-line",
        "arrow-key-prefix",
        "backward-char",
        "backward-delete-char",
        "backward-kill-line",
        "backward-kill-word",
        "backward-word",
        "beginning-of-history",
        "beginning-of-line",
        "bracketed-paste-begin",
        "call-last-kbd-macro",
        "capitalize-word",
        "character-search",
        "character-search-backward",
        "clear-display",
        "clear-screen",
        "complete",
        "complete-command",
        "complete-filename",
        "complete-hostname",
        "complete-into-braces",
        "complete-username",
        "complete-variable",
        "copy-backward-word",
        "copy-forward-word",
        "copy-region-as-kill",
        "delete-char",
        "delete-char-or-list",
        "delete-horizontal-space",
        "digit-argument",
        "do-uppercase-version",
        "downcase-word",
        "dump-functions",
        "dump-macros",
        "dump-variables",
        "dynamic-complete-history",
        "edit-and-execute-command",
        "emacs-editing-mode",
        "end-kbd-macro",
        "end-of-history",
        "end-of-line",
        "exchange-point-and-mark",
        "forward-backward-delete-char",
        "forward-char",
        "forward-search-history",
        "forward-word",
        "glob-complete-word",
        "glob-expand-word",
        "history-and-alias-expand-line",
        "history-expand-line",
        "history-search-backward",
        "history-search-forward",
        "history-substring-search-backward",
        "history-substring-search-forward",
        "insert-comment",
        "insert-completions",
        "kill-line",
        "kill-region",
        "kill-whole-line",
        "kill-word",
        "magic-space",
        "menu-complete",
        "menu-complete-backward",
        "next-history",
        "next-screen-line",
        "non-incremental-forward-search-history",
        "non-incremental-reverse-search-history",
        "old-menu-complete",
        "operate-and-get-next",
        "overwrite-mode",
        "possible-command-completions",
        "possible-completions",
        "possible-filename-completions",
        "possible-hostname-completions",
        "possible-username-completions",
        "possible-variable-completions",
        "previous-history",
        "previous-screen-line",
        "print-last-kbd-macro",
        "quoted-insert",
        "re-read-init-file",
        "redraw-current-line",
        "reverse-search-history",
        "revert-line",
        "self-insert",
        "set-mark",
        "shell-backward-kill-word",
        "shell-backward-word",
        "shell-expand-line",
        "shell-forward-word",
        "shell-kill-word",
        "shell-transpose-words",
        "skip-csi-sequence",
        "start-kbd-macro",
        "tab-insert",
        "tilde-expand",
        "transpose-chars",
        "transpose-words",
        "tty-status",
        "undo",
        "universal-argument",
        "unix-filename-rubout",
        "unix-line-discard",
        "unix-word-rubout",
        "upcase-word",
        "vi-editing-mode",
        "vi-movement-mode",
        "yank",
        "yank-last-arg",
        "yank-nth-arg",
        "yank-pop",
    ];

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Binding {
        Function(String),
        /// A macro: literal text inserted/typed. Stored, never executed by this module.
        Macro(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct KeyBinding {
        pub keymap: String,
        /// Decoded key-sequence bytes.
        pub keys: Vec<u8>,
        pub binding: Binding,
        pub line: usize,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Diagnostic {
        pub line: usize,
        pub message: String,
    }

    /// Context `$if` conditionals test against.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Context {
        pub mode: String,
        pub term: String,
        pub application: String,
    }

    impl Default for Context {
        fn default() -> Self {
            Self {
                mode: "emacs".into(),
                term: String::new(),
                application: String::new(),
            }
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Inputrc {
        /// `set` variables in order (last wins on lookup).
        pub variables: Vec<(String, String)>,
        pub bindings: Vec<KeyBinding>,
        /// `$include` paths, in order. Never followed here.
        pub includes: Vec<String>,
        pub diagnostics: Vec<Diagnostic>,
    }

    impl Inputrc {
        pub fn variable(&self, name: &str) -> Option<&str> {
            self.variables
                .iter()
                .rev()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }

        pub fn summary(&self) -> String {
            format!(
                "inputrc variables={} bindings={} includes={} diagnostics={}",
                self.variables.len(),
                self.bindings.len(),
                self.includes.len(),
                self.diagnostics.len()
            )
        }
    }

    /// Decode a quoted key-sequence body: `\C-x` control, `\M-x` meta (ESC prefix), `\e`, `\\`,
    /// `\"`, `\a\b\d\f\n\r\t\v`, `\nnn` octal, `\xHH` hex, plain characters as UTF-8.
    pub fn decode_key_sequence(body: &str) -> Option<Vec<u8>> {
        let chars: Vec<char> = body.chars().collect();
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < chars.len() {
            if out.len() > MAX_KEY_BYTES {
                return None;
            }
            if chars[i] != '\\' {
                let mut buf = [0u8; 4];
                out.extend_from_slice(chars[i].encode_utf8(&mut buf).as_bytes());
                i += 1;
                continue;
            }
            i += 1;
            match chars.get(i) {
                Some('C') if chars.get(i + 1) == Some(&'-') => {
                    let c = *chars.get(i + 2)?;
                    let byte = match c {
                        '?' => 0x7f,
                        '@' => 0,
                        c if c.is_ascii() => (c.to_ascii_uppercase() as u8) & 0x1f,
                        _ => return None,
                    };
                    out.push(byte);
                    i += 3;
                }
                Some('M') if chars.get(i + 1) == Some(&'-') => {
                    out.push(0x1b);
                    i += 2;
                    // The meta'd character may itself be \C-x etc.;
                    // reprocess from here by recursing on the rest
                    // is overkill: handle one plain char or escape.
                    if chars.get(i) == Some(&'\\') {
                        continue;
                    }
                    let c = *chars.get(i)?;
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    i += 1;
                }
                Some('e') => {
                    out.push(0x1b);
                    i += 1;
                }
                Some('a') => {
                    out.push(7);
                    i += 1;
                }
                Some('b') => {
                    out.push(8);
                    i += 1;
                }
                Some('d') => {
                    out.push(0x7f);
                    i += 1;
                }
                Some('f') => {
                    out.push(12);
                    i += 1;
                }
                Some('n') => {
                    out.push(b'\n');
                    i += 1;
                }
                Some('r') => {
                    out.push(b'\r');
                    i += 1;
                }
                Some('t') => {
                    out.push(b'\t');
                    i += 1;
                }
                Some('v') => {
                    out.push(11);
                    i += 1;
                }
                Some('\\') => {
                    out.push(b'\\');
                    i += 1;
                }
                Some('"') => {
                    out.push(b'"');
                    i += 1;
                }
                Some('\'') => {
                    out.push(b'\'');
                    i += 1;
                }
                Some('x') => {
                    let hex: String = chars.iter().skip(i + 1).take(2).collect();
                    if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    out.push(u8::from_str_radix(&hex, 16).ok()?);
                    i += 3;
                }
                Some(c) if c.is_ascii_digit() => {
                    let oct: String = chars
                        .iter()
                        .skip(i)
                        .take_while(|c| ('0'..='7').contains(c))
                        .take(3)
                        .collect();
                    let value = u32::from_str_radix(&oct, 8).ok()?;
                    if value > 255 {
                        return None;
                    }
                    out.push(value as u8);
                    i += oct.len();
                }
                _ => return None,
            }
        }
        if out.is_empty() || out.len() > MAX_KEY_BYTES {
            return None;
        }
        Some(out)
    }

    fn default_keymap(mode: &str) -> &'static str {
        if mode == "vi" {
            "vi-insert"
        } else {
            "emacs"
        }
    }

    /// Parse inputrc text under a conditional context.
    pub fn parse(text: &str, ctx: &Context) -> Inputrc {
        let mut rc = Inputrc::default();
        if text.len() > MAX_INPUT {
            rc.diagnostics.push(Diagnostic {
                line: 0,
                message: "input too large".into(),
            });
            return rc;
        }
        let mut keymap = default_keymap(&ctx.mode).to_string();
        // Conditional stack: (parent_active, branch_taken, active).
        let mut conds: Vec<(bool, bool, bool)> = Vec::new();
        let active = |conds: &[(bool, bool, bool)]| conds.last().map_or(true, |c| c.2);
        for (idx, raw) in text.lines().take(16_384).enumerate() {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let diag = |rc: &mut Inputrc, message: &str| {
                if rc.diagnostics.len() < 256 {
                    rc.diagnostics.push(Diagnostic {
                        line: line_no,
                        message: message.to_string(),
                    });
                }
            };
            if let Some(rest) = line.strip_prefix("$if") {
                let parent = active(&conds);
                let cond = eval_condition(rest.trim(), ctx);
                conds.push((parent, cond, parent && cond));
                continue;
            }
            if line == "$else" {
                match conds.last_mut() {
                    Some((parent, taken, act)) => {
                        *act = *parent && !*taken;
                        *taken = true;
                    }
                    None => diag(&mut rc, "$else without $if"),
                }
                continue;
            }
            if line == "$endif" {
                if conds.pop().is_none() {
                    diag(&mut rc, "$endif without $if");
                }
                continue;
            }
            if !active(&conds) {
                continue;
            }
            if let Some(rest) = line.strip_prefix("$include") {
                let path = rest.trim();
                if path.is_empty() || path.len() > 512 {
                    diag(&mut rc, "bad $include");
                } else if rc.includes.len() < 64 {
                    rc.includes.push(path.to_string());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("set ") {
                let mut fields = rest.splitn(2, char::is_whitespace);
                let (Some(name), Some(value)) = (fields.next(), fields.next()) else {
                    diag(&mut rc, "set needs a variable and value");
                    continue;
                };
                let value = value.trim();
                match variable_kind(name) {
                    None => diag(&mut rc, "unknown variable"),
                    Some(kind) => {
                        let ok = match kind {
                            VarKind::Bool => matches!(value, "on" | "off"),
                            VarKind::Int(lo, hi) => {
                                value.parse::<i64>().is_ok_and(|v| (lo..=hi).contains(&v))
                            }
                            VarKind::Enum(allowed) => allowed.contains(&value),
                            VarKind::Text => value.len() <= 256,
                        };
                        if ok {
                            if name == "keymap" {
                                keymap = value.to_string();
                            }
                            if name == "editing-mode" {
                                keymap = default_keymap(value).to_string();
                            }
                            rc.variables.push((name.to_string(), value.to_string()));
                        } else {
                            diag(&mut rc, "bad value for variable");
                        }
                    }
                }
                continue;
            }
            // Binding: "keys": rhs  |  Keyname: rhs
            let Some((lhs, rhs)) = split_binding(line) else {
                diag(&mut rc, "unrecognised line");
                continue;
            };
            let keys = if let Some(body) = lhs.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                decode_key_sequence(body)
            } else {
                decode_key_name(lhs)
            };
            let Some(keys) = keys else {
                diag(&mut rc, "bad key sequence");
                continue;
            };
            let binding =
                if let Some(body) = rhs.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    // Macro text: decode escapes to bytes, store as
                    // lossy text (macros are typed text).
                    match decode_key_sequence(body) {
                        Some(bytes) => Binding::Macro(String::from_utf8_lossy(&bytes).into_owned()),
                        None => {
                            diag(&mut rc, "bad macro");
                            continue;
                        }
                    }
                } else if FUNCTIONS.contains(&rhs) {
                    Binding::Function(rhs.to_string())
                } else {
                    diag(&mut rc, "unknown function");
                    continue;
                };
            if rc.bindings.len() >= MAX_BINDINGS {
                diag(&mut rc, "too many bindings");
                continue;
            }
            // Rebinding the same sequence in the same keymap
            // replaces, with a diagnostic.
            if let Some(slot) = rc
                .bindings
                .iter_mut()
                .find(|b| b.keymap == keymap && b.keys == keys)
            {
                slot.binding = binding;
                slot.line = line_no;
                diag(&mut rc, "key rebound");
            } else {
                rc.bindings.push(KeyBinding {
                    keymap: keymap.clone(),
                    keys,
                    binding,
                    line: line_no,
                });
            }
        }
        if !conds.is_empty() {
            rc.diagnostics.push(Diagnostic {
                line: 0,
                message: "unterminated $if".into(),
            });
        }
        rc
    }

    fn split_binding(line: &str) -> Option<(&str, &str)> {
        if line.starts_with('"') {
            // Find closing quote honouring \" escapes.
            let bytes = line.as_bytes();
            let mut i = 1usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 1,
                    b'"' => {
                        let rest = line[i + 1..].trim_start();
                        let rhs = rest.strip_prefix(':')?.trim();
                        return Some((&line[..=i], rhs));
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        } else {
            let (lhs, rhs) = line.split_once(':')?;
            Some((lhs.trim(), rhs.trim()))
        }
    }

    /// Bare key names: `Control-u`, `Meta-p`, `ESC`, `TAB`, `DEL`, `RET`, `SPC`, `Rubout`, single
    /// characters.
    fn decode_key_name(name: &str) -> Option<Vec<u8>> {
        if let Some(rest) = name.strip_prefix("Control-") {
            let c = single_char(rest)?;
            return Some(vec![match c {
                '?' => 0x7f,
                c if c.is_ascii() => (c.to_ascii_uppercase() as u8) & 0x1f,
                _ => return None,
            }]);
        }
        // Iterative, capped (proof24): recursive Meta-
        // decoding had no depth cap (40k repetitions =
        // stack-overflow abort) and bypassed MAX_KEY_BYTES,
        // which only the quoted form enforced.
        let mut metas = 0usize;
        let mut rest = name;
        while let Some(r) = rest.strip_prefix("Meta-") {
            metas += 1;
            if metas > MAX_KEY_BYTES {
                return None;
            }
            rest = r;
        }
        if metas > 0 {
            let tail = decode_key_name(rest)?;
            if metas + tail.len() > MAX_KEY_BYTES {
                return None;
            }
            let mut out = vec![0x1b; metas];
            out.extend(tail);
            return Some(out);
        }
        Some(match name {
            "ESC" => vec![0x1b],
            "TAB" => vec![b'\t'],
            "DEL" | "Rubout" => vec![0x7f],
            "RET" => vec![b'\n'],
            "SPC" => vec![b' '],
            _ => {
                let c = single_char(name)?;
                let mut buf = [0u8; 4];
                c.encode_utf8(&mut buf).as_bytes().to_vec()
            }
        })
    }

    fn single_char(s: &str) -> Option<char> {
        let mut it = s.chars();
        match (it.next(), it.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    }

    fn eval_condition(cond: &str, ctx: &Context) -> bool {
        // Forms: mode=vi | term=xterm | application=bash, with
        // optional leading `!` negation (a GNU extension some
        // files use; harmless to support).
        let (negate, cond) = match cond.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, cond),
        };
        let result = match cond.split_once('=') {
            Some(("mode", v)) => ctx.mode == v.trim(),
            Some(("term", v)) => ctx.term == v.trim(),
            Some(("application", v)) => ctx.application == v.trim(),
            // Unknown/malformed is false even negated: a
            // condition we cannot evaluate must not activate
            // its branch by negation (proof23, fail-closed).
            _ => return false,
        };
        result != negate
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_and_conditionals() {
            let text = "\
# comment
set editing-mode emacs
set bell-style visible
set history-size 5000
set bogus-var on
\"\\C-x\\C-r\": re-read-init-file
\"\\M-p\": history-search-backward
Control-u: universal-argument
\"\\C-g\": \"hello\\n\"
$if mode=vi
\"\\C-a\": beginning-of-line
$else
\"\\C-a\": beginning-of-history
$endif
$include ~/.inputrc.local
";
            let rc = parse(text, &Context::default());
            assert_eq!(rc.variable("bell-style"), Some("visible"));
            assert_eq!(rc.includes, vec!["~/.inputrc.local"]);
            assert_eq!(rc.diagnostics.len(), 1); // bogus-var
            let find = |keys: &[u8]| {
                rc.bindings
                    .iter()
                    .find(|b| b.keys == keys)
                    .map(|b| &b.binding)
            };
            assert_eq!(
                find(&[0x18, 0x12]),
                Some(&Binding::Function("re-read-init-file".into()))
            );
            assert_eq!(
                find(&[0x1b, b'p']),
                Some(&Binding::Function("history-search-backward".into()))
            );
            assert_eq!(
                find(&[0x15]),
                Some(&Binding::Function("universal-argument".into()))
            );
            assert_eq!(find(&[7]), Some(&Binding::Macro("hello\n".into())));
            assert_eq!(
                find(&[1]),
                Some(&Binding::Function("beginning-of-history".into()))
            );
            // vi context takes the other branch and keymap.
            let vi = parse(
                text,
                &Context {
                    mode: "vi".into(),
                    ..Default::default()
                },
            );
            assert!(vi.bindings.iter().any(
                |b| b.keys == [1] && b.binding == Binding::Function("beginning-of-line".into())
            ));
        }

        #[test]
        fn key_decoding_and_conflicts() {
            assert_eq!(decode_key_sequence("\\C-?"), Some(vec![0x7f]));
            assert_eq!(decode_key_sequence("\\M-\\C-x"), Some(vec![0x1b, 0x18]));
            assert_eq!(decode_key_sequence("\\x41\\101"), Some(vec![b'A', b'A']));
            assert_eq!(decode_key_sequence("\\e[A"), Some(vec![0x1b, b'[', b'A']));
            assert_eq!(decode_key_sequence("\\q"), None);
            assert_eq!(decode_key_sequence(""), None);
            let rc = parse(
                "\"\\C-x\": abort\n\"\\C-x\\C-c\": abort\n\"\\C-x\": yank\n",
                &Context::default(),
            );
            assert_eq!(rc.bindings.len(), 2);
            assert!(rc.diagnostics.iter().any(|d| d.message == "key rebound"));
            assert!(!rc.summary().contains("abort"));
        }
    }
}

pub mod bdf_font {
    //! BDF (Glyph Bitmap Distribution Format) bitmap fonts.
    //!
    //! The X11 bitmap font format: a header (`STARTFONT`, `FONT` XLFD name, `SIZE`,
    //! `FONTBOUNDINGBOX`, properties), then `CHARS n` glyph records (`STARTCHAR`, `ENCODING`,
    //! `SWIDTH`, `DWIDTH`, `BBX`, `BITMAP` hex rows, `ENDCHAR`). Leap-21 parsed PSF console fonts
    //! and Leap-17 DECDLD downloadable fonts; BDF is what `xterm -fn`, `mkfontdir` and most
    //! bitmap-font archives ship.
    //!
    //! Validation is strict where a renderer would trust the file: bitmap row count must equal the
    //! glyph height, hex width must cover the glyph width, dimensions and glyph counts are capped
    //! as products, duplicate encodings are diagnosed. A layout plan positions glyphs by `DWIDTH`
    //! advance and `BBX` offsets against a baseline.

    pub const MAX_INPUT: usize = 16 * 1_024 * 1_024;
    pub const MAX_GLYPHS: usize = 65_536;
    pub const MAX_DIM: i32 = 256;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Glyph {
        pub name: String,
        /// Unicode code point, or -1 for unencoded glyphs.
        pub encoding: i32,
        pub dwidth: (i32, i32),
        pub swidth: Option<(i32, i32)>,
        /// (width, height, x_offset, y_offset); y_offset is the distance from the baseline to the
        /// bottom of the box.
        pub bbx: (i32, i32, i32, i32),
        /// Bitmap rows, top first; bit 7 of byte 0 is leftmost.
        pub bitmap: Vec<Vec<u8>>,
    }

    impl Glyph {
        pub fn pixel(&self, x: i32, y: i32) -> bool {
            if x < 0 || y < 0 || x >= self.bbx.0 || y >= self.bbx.1 {
                return false;
            }
            self.bitmap
                .get(y as usize)
                .and_then(|row| row.get((x / 8) as usize))
                .is_some_and(|byte| byte & (0x80 >> (x % 8)) != 0)
        }
        /// Ink pixel count.
        pub fn ink(&self) -> usize {
            self.bitmap
                .iter()
                .flat_map(|row| row.iter())
                .map(|b| b.count_ones() as usize)
                .sum()
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct BdfFont {
        pub version: String,
        pub name: String,
        pub size: Option<(i32, i32, i32)>,
        pub bounding_box: Option<(i32, i32, i32, i32)>,
        pub properties: Vec<(String, String)>,
        pub glyphs: Vec<Glyph>,
        pub diagnostics: Vec<String>,
    }

    fn ints(fields: &[&str], n: usize) -> Option<Vec<i32>> {
        if fields.len() < n {
            return None;
        }
        fields[..n].iter().map(|f| f.parse().ok()).collect()
    }

    impl BdfFont {
        pub fn parse(text: &str) -> Self {
            let mut font = Self::default();
            if text.len() > MAX_INPUT {
                font.diagnostics.push("input too large".into());
                return font;
            }
            let mut lines = text.lines().peekable();
            let mut declared_chars: Option<usize> = None;
            while let Some(raw) = lines.next() {
                let line = raw.trim();
                let mut fields = line.split_whitespace();
                let Some(head) = fields.next() else { continue };
                let rest: Vec<&str> = fields.collect();
                match head {
                    "STARTFONT" => font.version = rest.first().unwrap_or(&"").to_string(),
                    "FONT" => {
                        font.name = line[4..].trim().chars().take(256).collect();
                    }
                    "SIZE" => {
                        if let Some(v) = ints(&rest, 3) {
                            font.size = Some((v[0], v[1], v[2]));
                        }
                    }
                    "FONTBOUNDINGBOX" => {
                        if let Some(v) = ints(&rest, 4) {
                            font.bounding_box = Some((v[0], v[1], v[2], v[3]));
                        }
                    }
                    "STARTPROPERTIES" => {
                        for prop in lines.by_ref() {
                            let prop = prop.trim();
                            if prop == "ENDPROPERTIES" {
                                break;
                            }
                            if font.properties.len() >= 256 {
                                continue;
                            }
                            if let Some((k, v)) = prop.split_once(char::is_whitespace) {
                                font.properties.push((
                                    k.chars().take(64).collect(),
                                    v.trim().trim_matches('"').chars().take(256).collect(),
                                ));
                            }
                        }
                    }
                    "CHARS" => {
                        declared_chars = rest.first().and_then(|s| s.parse().ok());
                    }
                    "STARTCHAR" => {
                        let name = rest.first().unwrap_or(&"").chars().take(64).collect();
                        match Self::parse_glyph(name, &mut lines) {
                            Ok(glyph) => {
                                if font.glyphs.len() >= MAX_GLYPHS {
                                    font.diagnostics.push("too many glyphs".into());
                                } else {
                                    if glyph.encoding >= 0
                                        && font.glyphs.iter().any(|g| g.encoding == glyph.encoding)
                                    {
                                        font.diagnostics
                                            .push(format!("duplicate encoding {}", glyph.encoding));
                                    }
                                    font.glyphs.push(glyph);
                                }
                            }
                            Err(msg) => {
                                if font.diagnostics.len() < 64 {
                                    font.diagnostics.push(msg);
                                }
                            }
                        }
                    }
                    "ENDFONT" => break,
                    "COMMENT" | "CONTENTVERSION" | "METRICSSET" | "SWIDTH1" | "DWIDTH1"
                    | "VVECTOR" => {}
                    _ => {}
                }
            }
            if let Some(n) = declared_chars {
                if n != font.glyphs.len() {
                    font.diagnostics
                        .push(format!("CHARS declares {n}, parsed {}", font.glyphs.len()));
                }
            }
            font
        }

        fn parse_glyph<'a>(
            name: String,
            lines: &mut impl Iterator<Item = &'a str>,
        ) -> Result<Glyph, String> {
            let mut glyph = Glyph {
                name,
                encoding: -1,
                dwidth: (0, 0),
                swidth: None,
                bbx: (0, 0, 0, 0),
                bitmap: Vec::new(),
            };
            let mut saw_bitmap = false;
            while let Some(raw) = lines.next() {
                let line = raw.trim();
                let mut fields = line.split_whitespace();
                let Some(head) = fields.next() else { continue };
                let rest: Vec<&str> = fields.collect();
                match head {
                    "ENCODING" => {
                        glyph.encoding = rest
                            .first()
                            .and_then(|s| s.parse().ok())
                            .ok_or("bad ENCODING")?;
                        if glyph.encoding < -1 || glyph.encoding > 0x10FFFF {
                            return Err("ENCODING out of range".into());
                        }
                    }
                    "DWIDTH" => {
                        let v = ints(&rest, 2).ok_or("bad DWIDTH")?;
                        if v.iter().any(|d| d.unsigned_abs() > MAX_DIM as u32) {
                            return Err("DWIDTH out of range".into());
                        }
                        glyph.dwidth = (v[0], v[1]);
                    }
                    "SWIDTH" => {
                        let v = ints(&rest, 2).ok_or("bad SWIDTH")?;
                        if v.iter().any(|d| d.unsigned_abs() > 100_000) {
                            return Err("SWIDTH out of range".into());
                        }
                        glyph.swidth = Some((v[0], v[1]));
                    }
                    "BBX" => {
                        let v = ints(&rest, 4).ok_or("bad BBX")?;
                        if !(0..=MAX_DIM).contains(&v[0])
                            || !(0..=MAX_DIM).contains(&v[1])
                            || v[2].unsigned_abs() > MAX_DIM as u32
                            || v[3].unsigned_abs() > MAX_DIM as u32
                        {
                            return Err("BBX out of range".into());
                        }
                        glyph.bbx = (v[0], v[1], v[2], v[3]);
                    }
                    "BITMAP" => {
                        saw_bitmap = true;
                        let (w, h, _, _) = glyph.bbx;
                        let row_bytes = ((w + 7) / 8).max(0) as usize;
                        for _ in 0..h {
                            let row_line = lines.next().ok_or("truncated BITMAP")?.trim();
                            if row_line.len() < row_bytes * 2
                                || row_line.len() > row_bytes * 2 + 2
                                || !row_line.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                return Err("bad BITMAP row".into());
                            }
                            let mut row = Vec::with_capacity(row_bytes);
                            let bytes = row_line.as_bytes();
                            for i in 0..row_bytes {
                                let hi = (bytes[i * 2] as char).to_digit(16).unwrap();
                                let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap();
                                row.push(((hi << 4) | lo) as u8);
                            }
                            glyph.bitmap.push(row);
                        }
                    }
                    "ENDCHAR" => {
                        if glyph.bbx.1 > 0 && !saw_bitmap {
                            return Err("glyph without BITMAP".into());
                        }
                        return Ok(glyph);
                    }
                    _ => {}
                }
            }
            Err("unterminated glyph".into())
        }

        pub fn glyph(&self, codepoint: u32) -> Option<&Glyph> {
            self.glyphs.iter().find(|g| g.encoding == codepoint as i32)
        }

        pub fn property(&self, name: &str) -> Option<&str> {
            self.properties
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        }

        /// Layout plan for one line of text: each glyph placed at `(pen_x + bbx_xoff, baseline -
        /// bbx_yoff - bbx_height)` with the pen advancing by `DWIDTH`. Missing glyphs fall back to
        /// encoding 0 (`.notdef`) when present and are counted either way.
        pub fn layout(&self, text: &str) -> Layout {
            let mut placed = Vec::new();
            let mut pen_x: i32 = 0;
            let mut missing = 0usize;
            for c in text.chars().take(4_096) {
                let glyph = self.glyph(c as u32).or_else(|| {
                    missing += 1;
                    self.glyph(0)
                });
                match glyph {
                    Some(g) => {
                        placed.push(PlacedGlyph {
                            codepoint: c as u32,
                            x: pen_x.saturating_add(g.bbx.2),
                            y: -(g.bbx.3 + g.bbx.1),
                            width: g.bbx.0,
                            height: g.bbx.1,
                        });
                        pen_x = pen_x.saturating_add(g.dwidth.0);
                    }
                    None => {
                        pen_x = pen_x.saturating_add(self.bounding_box.map_or(8, |b| b.0));
                    }
                }
            }
            Layout {
                placed,
                advance: pen_x,
                missing,
            }
        }

        pub fn summary(&self) -> String {
            format!(
                "bdf glyphs={} properties={} diagnostics={}",
                self.glyphs.len(),
                self.properties.len(),
                self.diagnostics.len()
            )
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PlacedGlyph {
        pub codepoint: u32,
        /// Left edge relative to the pen origin.
        pub x: i32,
        /// Top edge relative to the baseline (negative = above).
        pub y: i32,
        pub width: i32,
        pub height: i32,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Layout {
        pub placed: Vec<PlacedGlyph>,
        pub advance: i32,
        pub missing: usize,
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const FONT: &str = "\
STARTFONT 2.1
FONT -misc-fixed-medium-r-normal--13-120-75-75-c-70-iso10646-1
SIZE 13 75 75
FONTBOUNDINGBOX 7 13 0 -3
STARTPROPERTIES 2
FONT_ASCENT 10
FONT_DESCENT 3
ENDPROPERTIES
CHARS 3
STARTCHAR .notdef
ENCODING 0
SWIDTH 500 0
DWIDTH 7 0
BBX 7 13 0 -3
BITMAP
7C
82
82
82
82
82
82
82
82
82
82
82
7C
ENDCHAR
STARTCHAR A
ENCODING 65
SWIDTH 500 0
DWIDTH 7 0
BBX 7 10 0 0
BITMAP
38
44
82
82
FE
82
82
82
82
82
ENDCHAR
STARTCHAR space
ENCODING 32
DWIDTH 7 0
BBX 0 0 0 0
BITMAP
ENDCHAR
ENDFONT
";

        #[test]
        fn parse_and_layout() {
            let font = BdfFont::parse(FONT);
            assert!(font.diagnostics.is_empty(), "{:?}", font.diagnostics);
            assert_eq!(font.glyphs.len(), 3);
            assert_eq!(font.property("FONT_ASCENT"), Some("10"));
            let a = font.glyph(65).unwrap();
            assert!(a.pixel(2, 0) && a.pixel(3, 0) && a.pixel(4, 0));
            assert!(!a.pixel(0, 0));
            assert!(a.ink() > 20);
            assert!(font.glyph(66).is_none());
            let layout = font.layout("A A€");
            assert_eq!(layout.advance, 28);
            assert_eq!(layout.missing, 1);
            assert_eq!(layout.placed[0].y, -10);
        }

        #[test]
        fn hostile_fonts() {
            // Truncated bitmap, bad hex, absurd BBX, duplicate.
            let font = BdfFont::parse(
                "STARTFONT 2.1\nCHARS 4\n\
                 STARTCHAR x\nENCODING 88\nDWIDTH 7 0\nBBX 7 3 0 0\nBITMAP\nFF\nENDCHAR\n\
                 STARTCHAR y\nENCODING 89\nDWIDTH 7 0\nBBX 9999 3 0 0\nBITMAP\nFF\nFF\nFF\nENDCHAR\n\
                 STARTCHAR A\nENCODING 65\nDWIDTH 7 0\nBBX 1 1 0 0\nBITMAP\n80\nENDCHAR\n\
                 STARTCHAR A2\nENCODING 65\nDWIDTH 7 0\nBBX 1 1 0 0\nBITMAP\n80\nENDCHAR\n\
                 ENDFONT\n",
            );
            assert_eq!(font.glyphs.len(), 2);
            assert!(font.diagnostics.len() >= 3, "{:?}", font.diagnostics);
            assert!(!font.summary().contains("fixed"));
        }
    }
}

pub mod iso2022 {
    //! ISO/IEC 2022 code extension: designation and invocation.
    //!
    //! `charset.rs` models the DEC-flavoured G0–G3 state a VT terminal uses; this is the general
    //! framework underneath: 94-character sets (`ESC ( B` ASCII), 96-character sets (`ESC - A` ISO
    //! 8859-1 right half), multi-byte 94ⁿ sets (`ESC $ ( D` JIS X 0208, `ESC $ ( A` GB 2312, `ESC $
    //! ( C` KS X 1001), 96ⁿ sets, invocation of G1/G2/G3 into GR and of any set into GL,
    //! locking/single shifts, C0/C1 set designation (`ESC ! …`, `ESC " …`), DOCS (`ESC % G`
    //! designates UTF-8 and suspends 2022; `ESC % @` returns), and announcement sequences (`ESC SP
    //! …`) that declare which facilities a stream uses.
    //!
    //! The decoder is chunk-split-safe (a chunk may end inside an escape sequence or between the
    //! bytes of a multi-byte character) and total: unknown designators are reported as events,
    //! never guessed at.

    /// Which graphic set slot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Slot {
        G0,
        G1,
        G2,
        G3,
    }

    /// Shape of a designated set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SetKind {
        /// 94 characters, bytes 0x21..=0x7E, one byte each.
        G94,
        /// 96 characters, bytes 0x20..=0x7F, one byte each.
        G96,
        /// Multi-byte 94ⁿ: `n` bytes each 0x21..=0x7E.
        G94n(u8),
        /// Multi-byte 96ⁿ: `n` bytes each 0x20..=0x7F.
        G96n(u8),
    }

    impl SetKind {
        pub fn bytes_per_char(&self) -> usize {
            match self {
                SetKind::G94 | SetKind::G96 => 1,
                SetKind::G94n(n) | SetKind::G96n(n) => (*n).clamp(1, 4) as usize,
            }
        }
        fn byte_ok(&self, b: u8, gr: bool) -> bool {
            // In GR the byte has the high bit set; strip it.
            let b = if gr { b & 0x7f } else { b };
            match self {
                SetKind::G94 | SetKind::G94n(_) => (0x21..=0x7e).contains(&b),
                SetKind::G96 | SetKind::G96n(_) => (0x20..=0x7f).contains(&b),
            }
        }
    }

    /// A designated character set: final byte(s) identify it in the ISO register; intermediates
    /// (0x20..=0x2F) may precede the final byte for sets registered later.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DesignatedSet {
        pub kind: SetKind,
        /// Intermediate + final bytes, e.g. `B`, `!E`, `D`.
        pub designator: Vec<u8>,
    }

    impl DesignatedSet {
        /// Registered name for well-known designators.
        pub fn name(&self) -> Option<&'static str> {
            Some(match (self.kind, self.designator.as_slice()) {
                (SetKind::G94, b"B") => "ASCII",
                (SetKind::G94, b"J") => "JIS X 0201 Romaji",
                (SetKind::G94, b"I") => "JIS X 0201 Katakana",
                (SetKind::G94, b"0") => "DEC Special Graphics",
                (SetKind::G96, b"A") => "ISO 8859-1 right half",
                (SetKind::G96, b"B") => "ISO 8859-2 right half",
                (SetKind::G96, b"C") => "ISO 8859-3 right half",
                (SetKind::G96, b"D") => "ISO 8859-4 right half",
                (SetKind::G96, b"F") => "ISO 8859-7 right half",
                (SetKind::G96, b"G") => "ISO 8859-6 right half",
                (SetKind::G96, b"H") => "ISO 8859-8 right half",
                (SetKind::G96, b"L") => "ISO 8859-5 right half",
                (SetKind::G96, b"M") => "ISO 8859-9 right half",
                (SetKind::G96, b"T") => "ISO 8859-11 right half",
                (SetKind::G96, b"V") => "ISO 8859-10 right half",
                (SetKind::G96, b"Y") => "ISO 8859-13 right half",
                (SetKind::G96, b"b") => "ISO 8859-15 right half",
                (SetKind::G94n(2), b"@") => "JIS X 0208-1978",
                (SetKind::G94n(2), b"A") => "GB 2312",
                (SetKind::G94n(2), b"B") => "JIS X 0208-1983",
                (SetKind::G94n(2), b"C") => "KS X 1001",
                (SetKind::G94n(2), b"D") => "JIS X 0212",
                (SetKind::G94n(2), b"E") => "ISO-IR-165 (GB/T 12345)",
                (SetKind::G94n(2), b"G") => "CNS 11643 plane 1",
                (SetKind::G94n(2), b"H") => "CNS 11643 plane 2",
                _ => return None,
            })
        }
    }

    /// One decoded unit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Event {
        /// A graphic character: the set it came from and its code bytes with GR high bits stripped.
        Char {
            set: DesignatedSet,
            code: Vec<u8>,
        },
        /// C0 control (0x00..=0x1F, 0x7F) or C1 (0x80..=0x9F, or its 7-bit `ESC Fe` form,
        /// normalised to the C1 byte).
        Control(u8),
        Designate {
            slot: Slot,
            set: DesignatedSet,
        },
        /// GL/GR invocation changed (locking shift).
        Invoke {
            gl: Slot,
            gr: Option<Slot>,
        },
        /// DOCS: `true` = UTF-8 designated (`ESC % G`), 2022 suspended; `false` = return (`ESC %
        /// @`).
        DocsUtf8(bool),
        /// Announcement `ESC SP x`: declares facilities used.
        Announce(u8),
        /// C0/C1 set designation (`ESC ! x` / `ESC " x`).
        DesignateControl {
            c1: bool,
            designator: u8,
        },
        /// A byte that is not legal in the currently invoked sets, or a malformed escape sequence.
        /// Reported and discarded; decoding continues.
        Error {
            byte: u8,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Ground,
        Escape,
        /// Collecting intermediates after ESC.
        EscapeIntermediates,
        /// Inside a multi-byte character: bytes still needed, and whether it came via GR.
        MultiByte {
            remaining: usize,
            gr: bool,
        },
    }

    /// Chunk-split-safe ISO 2022 stream decoder.
    #[derive(Debug, Clone)]
    pub struct Decoder {
        slots: [Option<DesignatedSet>; 4],
        gl: Slot,
        gr: Option<Slot>,
        single_shift: Option<Slot>,
        state: State,
        intermediates: Vec<u8>,
        pending_code: Vec<u8>,
        pending_set: Option<DesignatedSet>,
        pub chars: usize,
        pub controls: usize,
        pub errors: usize,
    }

    fn slot_index(slot: Slot) -> usize {
        match slot {
            Slot::G0 => 0,
            Slot::G1 => 1,
            Slot::G2 => 2,
            Slot::G3 => 3,
        }
    }

    impl Default for Decoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Decoder {
        /// Initial state per ISO 2022 / ECMA-35 practice: G0 = ASCII invoked into GL, G1 = ISO
        /// 8859-1 right half invoked into GR, G2/G3 undesignated.
        pub fn new() -> Self {
            Self {
                slots: [
                    Some(DesignatedSet {
                        kind: SetKind::G94,
                        designator: b"B".to_vec(),
                    }),
                    Some(DesignatedSet {
                        kind: SetKind::G96,
                        designator: b"A".to_vec(),
                    }),
                    None,
                    None,
                ],
                gl: Slot::G0,
                gr: Some(Slot::G1),
                single_shift: None,
                state: State::Ground,
                intermediates: Vec::new(),
                pending_code: Vec::new(),
                pending_set: None,
                chars: 0,
                controls: 0,
                errors: 0,
            }
        }

        pub fn designated(&self, slot: Slot) -> Option<&DesignatedSet> {
            self.slots[slot_index(slot)].as_ref()
        }
        pub fn invoked(&self) -> (Slot, Option<Slot>) {
            (self.gl, self.gr)
        }
        pub fn is_pending(&self) -> bool {
            self.state != State::Ground
        }

        pub fn feed(&mut self, chunk: &[u8]) -> Vec<Event> {
            let mut events = Vec::new();
            for &b in chunk.iter().take(1 << 20) {
                self.step(b, &mut events);
            }
            events
        }

        fn error(&mut self, events: &mut Vec<Event>, byte: u8) {
            self.errors = self.errors.saturating_add(1);
            events.push(Event::Error { byte });
        }

        fn step(&mut self, b: u8, events: &mut Vec<Event>) {
            match self.state {
                State::MultiByte { remaining, gr } => {
                    let set = self.pending_set.clone().unwrap();
                    if set.kind.byte_ok(b, gr) {
                        self.pending_code.push(b & 0x7f);
                        if remaining == 1 {
                            self.chars = self.chars.saturating_add(1);
                            events.push(Event::Char {
                                set,
                                code: std::mem::take(&mut self.pending_code),
                            });
                            self.pending_set = None;
                            self.state = State::Ground;
                        } else {
                            self.state = State::MultiByte {
                                remaining: remaining - 1,
                                gr,
                            };
                        }
                    } else {
                        // Abandon the partial character, report,
                        // and reprocess this byte from ground.
                        self.pending_code.clear();
                        self.pending_set = None;
                        self.state = State::Ground;
                        self.error(events, b);
                        self.step(b, events);
                    }
                }
                State::Escape => self.escape_byte(b, events, true),
                State::EscapeIntermediates => self.escape_byte(b, events, false),
                State::Ground => self.ground_byte(b, events),
            }
        }

        fn ground_byte(&mut self, b: u8, events: &mut Vec<Event>) {
            match b {
                0x1b => {
                    self.intermediates.clear();
                    self.state = State::Escape;
                }
                0x0e => self.invoke(Slot::G1, events), // SO / LS1
                0x0f => self.invoke(Slot::G0, events), // SI / LS0
                0x8e => self.single_shift = Some(Slot::G2), // SS2 (C1 form)
                0x8f => self.single_shift = Some(Slot::G3), // SS3 (C1 form)
                0x20 => {
                    // SP occupies the GL area position outside
                    // every 94-set; it is always available.
                    self.chars = self.chars.saturating_add(1);
                    let set = self.slots[slot_index(self.gl)]
                        .clone()
                        .unwrap_or(DesignatedSet {
                            kind: SetKind::G94,
                            designator: b"B".to_vec(),
                        });
                    events.push(Event::Char {
                        set,
                        code: vec![0x20],
                    });
                }
                0x00..=0x1f | 0x7f => {
                    self.controls = self.controls.saturating_add(1);
                    events.push(Event::Control(b));
                }
                0x80..=0x9f => {
                    self.controls = self.controls.saturating_add(1);
                    events.push(Event::Control(b));
                }
                _ => {
                    let gr = b >= 0xa0;
                    let slot = if let Some(ss) = self.single_shift.take() {
                        ss
                    } else if gr {
                        match self.gr {
                            Some(slot) => slot,
                            None => {
                                self.error(events, b);
                                return;
                            }
                        }
                    } else {
                        self.gl
                    };
                    let Some(set) = self.slots[slot_index(slot)].clone() else {
                        self.error(events, b);
                        return;
                    };
                    if !set.kind.byte_ok(b, gr) {
                        self.error(events, b);
                        return;
                    }
                    let n = set.kind.bytes_per_char();
                    if n == 1 {
                        self.chars = self.chars.saturating_add(1);
                        events.push(Event::Char {
                            set,
                            code: vec![b & 0x7f],
                        });
                    } else {
                        self.pending_code = vec![b & 0x7f];
                        self.pending_set = Some(set);
                        self.state = State::MultiByte {
                            remaining: n - 1,
                            gr,
                        };
                    }
                }
            }
        }

        fn invoke(&mut self, slot: Slot, events: &mut Vec<Event>) {
            if self.gl != slot {
                self.gl = slot;
                events.push(Event::Invoke {
                    gl: self.gl,
                    gr: self.gr,
                });
            }
        }

        fn escape_byte(&mut self, b: u8, events: &mut Vec<Event>, first: bool) {
            // Intermediate bytes 0x20..=0x2F accumulate (capped).
            if (0x20..=0x2f).contains(&b) {
                if self.intermediates.len() >= 4 {
                    self.state = State::Ground;
                    self.error(events, b);
                    return;
                }
                self.intermediates.push(b);
                self.state = State::EscapeIntermediates;
                return;
            }
            self.state = State::Ground;
            let inter = std::mem::take(&mut self.intermediates);
            if inter.is_empty() {
                match b {
                    // Fe sequences: C1 controls in 7-bit form.
                    0x40..=0x5f => {
                        match b {
                            0x4e => self.single_shift = Some(Slot::G2), // SS2
                            0x4f => self.single_shift = Some(Slot::G3), // SS3
                            _ => {
                                self.controls = self.controls.saturating_add(1);
                                events.push(Event::Control(b + 0x40));
                            }
                        }
                    }
                    0x6e => self.invoke(Slot::G2, events), // LS2
                    0x6f => self.invoke(Slot::G3, events), // LS3
                    0x7c => {
                        // LS3R: G3 into GR.
                        self.gr = Some(Slot::G3);
                        events.push(Event::Invoke {
                            gl: self.gl,
                            gr: self.gr,
                        });
                    }
                    0x7d => {
                        self.gr = Some(Slot::G2); // LS2R
                        events.push(Event::Invoke {
                            gl: self.gl,
                            gr: self.gr,
                        });
                    }
                    0x7e => {
                        self.gr = Some(Slot::G1); // LS1R
                        events.push(Event::Invoke {
                            gl: self.gl,
                            gr: self.gr,
                        });
                    }
                    _ => self.error(events, b),
                }
                let _ = first;
                return;
            }
            // Sequences with intermediates.
            match inter.as_slice() {
                [b' '] => {
                    // Announcement: final 0x40..=0x7E.
                    if (0x40..=0x7e).contains(&b) {
                        events.push(Event::Announce(b));
                    } else {
                        self.error(events, b);
                    }
                }
                [b'%'] => match b {
                    b'G' => events.push(Event::DocsUtf8(true)),
                    b'@' => events.push(Event::DocsUtf8(false)),
                    _ => self.error(events, b),
                },
                [b'!'] => events.push(Event::DesignateControl {
                    c1: false,
                    designator: b,
                }),
                [b'"'] => events.push(Event::DesignateControl {
                    c1: true,
                    designator: b,
                }),
                [b'('] | [b')'] | [b'*'] | [b'+'] => {
                    let slot = match inter[0] {
                        b'(' => Slot::G0,
                        b')' => Slot::G1,
                        b'*' => Slot::G2,
                        _ => Slot::G3,
                    };
                    self.designate(slot, SetKind::G94, vec![b], b, events);
                }
                [b'-'] | [b'.'] | [b'/'] => {
                    // 96-sets designate into G1/G2/G3 only.
                    let slot = match inter[0] {
                        b'-' => Slot::G1,
                        b'.' => Slot::G2,
                        _ => Slot::G3,
                    };
                    self.designate(slot, SetKind::G96, vec![b], b, events);
                }
                [b'$'] => {
                    // ESC $ final: 94ⁿ into G0 (old form).
                    self.designate(Slot::G0, SetKind::G94n(2), vec![b], b, events);
                }
                [b'$', b'('] | [b'$', b')'] | [b'$', b'*'] | [b'$', b'+'] => {
                    let slot = match inter[1] {
                        b'(' => Slot::G0,
                        b')' => Slot::G1,
                        b'*' => Slot::G2,
                        _ => Slot::G3,
                    };
                    self.designate(slot, SetKind::G94n(2), vec![b], b, events);
                }
                [b'$', b'-'] | [b'$', b'.'] | [b'$', b'/'] => {
                    let slot = match inter[1] {
                        b'-' => Slot::G1,
                        b'.' => Slot::G2,
                        _ => Slot::G3,
                    };
                    self.designate(slot, SetKind::G96n(2), vec![b], b, events);
                }
                _ => {
                    // Designator with intermediates, e.g. ESC ( ! E:
                    // first intermediate selects the slot/kind as
                    // above, the rest belong to the designator.
                    let (slot, kind) = match inter[0] {
                        b'(' => (Slot::G0, SetKind::G94),
                        b')' => (Slot::G1, SetKind::G94),
                        b'*' => (Slot::G2, SetKind::G94),
                        b'+' => (Slot::G3, SetKind::G94),
                        b'-' => (Slot::G1, SetKind::G96),
                        b'.' => (Slot::G2, SetKind::G96),
                        b'/' => (Slot::G3, SetKind::G96),
                        _ => {
                            self.error(events, b);
                            return;
                        }
                    };
                    let mut designator = inter[1..].to_vec();
                    designator.push(b);
                    self.designate(slot, kind, designator, b, events);
                }
            }
        }

        fn designate(
            &mut self,
            slot: Slot,
            kind: SetKind,
            designator: Vec<u8>,
            final_byte: u8,
            events: &mut Vec<Event>,
        ) {
            // Final bytes for graphic sets are 0x30..=0x7E.
            if !(0x30..=0x7e).contains(&final_byte) {
                self.error(events, final_byte);
                return;
            }
            let set = DesignatedSet { kind, designator };
            self.slots[slot_index(slot)] = Some(set.clone());
            events.push(Event::Designate { slot, set });
        }

        pub fn summary(&self) -> String {
            format!(
                "iso2022 chars={} controls={} errors={} pending={}",
                self.chars,
                self.controls,
                self.errors,
                self.is_pending()
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn chars(events: &[Event]) -> Vec<Vec<u8>> {
            events
                .iter()
                .filter_map(|e| match e {
                    Event::Char { code, .. } => Some(code.clone()),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn designation_invocation_and_multibyte() {
            let mut d = Decoder::new();
            // ASCII in GL, 8859-1 in GR.
            let ev = d.feed(b"Hi \xe9");
            assert_eq!(
                chars(&ev),
                vec![b"H".to_vec(), b"i".to_vec(), b" ".to_vec(), vec![0x69]]
            );
            // Designate JIS X 0208 into G0 and print a 2-byte char.
            let ev = d.feed(b"\x1b$(D$\"");
            assert!(matches!(
                &ev[0],
                Event::Designate { slot: Slot::G0, set } if set.name() == Some("JIS X 0212")
            ));
            assert_eq!(chars(&ev), vec![b"$\"".to_vec()]);
            // Back to ASCII.
            let ev = d.feed(b"\x1b(Bok");
            assert_eq!(chars(&ev), vec![b"o".to_vec(), b"k".to_vec()]);
            // DEC special graphics designated into G1, SO invokes.
            let ev = d.feed(b"\x1b)0\x0eq\x0f");
            assert_eq!(chars(&ev), vec![b"q".to_vec()]);
            assert_eq!(
                d.designated(Slot::G1).unwrap().name(),
                Some("DEC Special Graphics")
            );
            // Single shift SS2 into a designated G2.
            let mut d = Decoder::new();
            d.feed(b"\x1b*A");
            let ev = d.feed(b"\x1bNxA");
            assert_eq!(chars(&ev), vec![b"x".to_vec(), b"A".to_vec()]);
            match &ev[0] {
                Event::Char { set, .. } => assert_eq!(set.designator, b"A"),
                _ => panic!("expected char"),
            }
        }

        #[test]
        fn docs_announce_controls_and_splits() {
            let mut d = Decoder::new();
            let ev = d.feed(b"\x1b%G\x1b%@\x1b M\x1b!B\x9b");
            assert_eq!(
                ev,
                vec![
                    Event::DocsUtf8(true),
                    Event::DocsUtf8(false),
                    Event::Announce(b'M'),
                    Event::DesignateControl {
                        c1: false,
                        designator: b'B'
                    },
                    Event::Control(0x9b),
                ]
            );
            // Chunk split inside designation and a 2-byte char.
            let wire = b"\x1b$(B$\"x";
            for cut in 0..=wire.len() {
                let mut d = Decoder::new();
                let mut ev = d.feed(&wire[..cut]);
                ev.extend(d.feed(&wire[cut..]));
                // After JIS designation, "$\"" is one char and
                // trailing 'x' alone is a partial char (pending).
                assert_eq!(chars(&ev), vec![b"$\"".to_vec()], "cut {cut}");
            }
            // SP is always available in GL even though it lies
            // outside every 94-set.
            let mut d = Decoder::new();
            assert_eq!(chars(&d.feed(b" ")), vec![b" ".to_vec()]);
        }

        #[test]
        fn set_names() {
            let jis = DesignatedSet {
                kind: SetKind::G94n(2),
                designator: b"B".to_vec(),
            };
            assert_eq!(jis.name(), Some("JIS X 0208-1983"));
            let mut d = Decoder::new();
            d.feed(b"Hi");
            assert!(!d.summary().contains("Hi"));
        }
    }
}
