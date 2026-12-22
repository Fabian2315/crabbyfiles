//! Leap-18: six more terminal subsystems the crate did not have.
//!
//! Leap-15/16/17 covered copy mode, hints, rect ops, HTML export,
//! Win32 input, OSC 66, tab stops, query replies, resize/scheme
//! reports, legacy keys, DECDLD soft fonts, DECUDK user keys, the
//! DEC locator, DECMC media copy, line attributes/DECSCA and VT52
//! mode. Earlier leaps covered sixel/kitty graphics
//! (`graphics.rs`), iTerm2 inline images (`image_plan.rs`, the
//! `File=` form of OSC 1337 only), shell-integration marks/cwd
//! (`shell_integration.rs`, incl. OSC 1337 `CurrentDir`/
//! `RemoteHost`), OSC 52/8/99/777/9;4 and asciinema cast v2
//! recording/playback. What remained is the next ring out:
//!
//! - [`regis`] — ReGIS vector graphics (`DCS p … ST`) over the
//!   800×480 space, filled-polygon pairing, and macrograph
//!   definition/invocation with recursion/expansion caps.
//! - [`tek4014`] — Tektronix 4010/4014 alpha/graph/point/
//!   special-point/incremental/GIN modes as a chunk-split-safe
//!   byte state machine with 10-bit coordinate decode.
//! - [`kitty_color`] — kitty OSC 21: batched set/query/reset of
//!   named colours and palette entries, X11 colour specs,
//!   query-reply encoding. `host_osc.rs` is OSC 10/11/12/17/19.
//! - [`iterm2_host`] — non-image OSC 1337 host commands
//!   (`SetUserVar`, `SetMark`, `RequestAttention`,
//!   `ClearScrollback`, `StealFocus`, `SetProfile`,
//!   `CopyToClipboard`/`EndCopy`, `ReportCellSize`,
//!   `ShellIntegrationVersion`) behind an explicit policy gate.
//! - [`legacy_recordings`] — util-linux `script` typescript +
//!   timing-file pairing and the ttyrec binary format, with a
//!   shared playback planner (speed, idle cap, seek).
//! - [`dec_hardware`] — DECLL LEDs, DECSWBV/DECSMBV bell
//!   volumes, bell rate-limiting/coalescing, margin bell, and
//!   the host-only, rate-limited ENQ answerback policy.
//!
//! Hostile-input discipline, as everywhere in this crate: inputs
//! capped before allocation (pre-allocation is `min(claimed,
//! cap)`, never a claimed length), forged public-field structs
//! re-validated at entry points, products capped as products,
//! checked/saturating arithmetic, linear scans, no panics on
//! arbitrary bytes, bounded retained state, and every `summary`
//! counts/shape only — drawn text, user-variable values,
//! clipboard captures, recording payloads and answerback strings
//! never appear in one.

pub mod regis {
    //! ReGIS vector graphics: parse, plan, macrographs.
    //! Wire form (the subset modelled here):
    //! `DCS [Ps] p commands ST` where `Ps` is omitted, `0` or
    //! `1`, and commands are single letters with optional
    //! parenthesised options and bracketed coordinates over an
    //! 800×480 space, origin top-left:
    //! - `P[x,y]` move; a signed component (`P[+10,-5]`) is
    //!   relative to the current position.
    //! - `V[x,y][x,y]…` polyline from the current position;
    //!   `V(B)` begins a filled polygon and `V(E)` ends it —
    //!   the pairing must balance within one scene.
    //! - `C[x,y]…` curve through the points; `C(B)[…]` is a
    //!   closed curve.
    //! - `T"text"` text at the current position, optionally
    //!   `T(S[w,h])"text"` with cell size 1–16 per axis.
    //! - `S(E)` erase screen, `S(I(n))` background intensity.
    //! - `W(I(n))` writing intensity, `W(Pn)` pattern,
    //!   `W(R|E|C|V|N)` writing mode (replace / erase /
    //!   complement / overlay / negative).
    //! - `R(P)` position report request.
    //! - `M("name") commands ;` macrograph definition,
    //!   `M(name)` invocation. Definitions are stored, never
    //!   executed at define time; expansion is depth-, cycle-
    //!   and total-ops-capped because a macrograph is stored
    //!   program output that later program output can trigger.
    //! Anything outside this subset (notably `L` alphabet
    //! loading) refuses the whole sequence rather than being
    //! silently dropped: a renderer that half-executes a scene
    //! draws a different picture than the program asked for.
    //! Coordinates that land outside the space are likewise
    //! refused, never clamped into a different drawing.

    /// Largest accepted DCS payload, in bytes.
    pub const MAX_DCS_BYTES: usize = 64 * 1024;
    /// Coordinate-space width (x is `0..WIDTH`).
    pub const WIDTH: i32 = 800;
    /// Coordinate-space height (y is `0..HEIGHT`).
    pub const HEIGHT: i32 = 480;
    /// Most ops in one scene (a macrograph body included).
    pub const MAX_OPS: usize = 4_096;
    /// Product cap: total coordinate points across one scene.
    pub const MAX_POINTS: usize = 8_192;
    /// Most points in one curve command.
    pub const MAX_CURVE_POINTS: usize = 64;
    /// Most characters in one text command.
    pub const MAX_TEXT_CHARS: usize = 512;
    /// Longest macrograph name, in characters.
    pub const MAX_MACRO_NAME: usize = 32;
    /// Most macrographs retained in the store.
    pub const MAX_MACROS: usize = 32;
    /// Product cap on ops retained across the store.
    pub const MAX_STORE_OPS: usize = 16_384;
    /// Deepest macrograph invocation nesting on expansion.
    pub const MAX_DEPTH: usize = 8;
    /// Most ops one expansion may produce.
    pub const MAX_EXPANSION_OPS: usize = 8_192;
    /// Highest intensity value (`S(I(n))` / `W(I(n))`).
    pub const MAX_INTENSITY: u8 = 3;
    /// Highest writing-pattern number (`W(Pn)`).
    pub const MAX_PATTERN: u8 = 9;

    /// One point in the 800×480 space. Fields are public, so
    /// every consumer re-validates with [`Point::validate`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Point {
        pub x: i32,
        pub y: i32,
    }

    impl Point {
        pub fn new(x: i32, y: i32) -> Option<Point> {
            let p = Point { x, y };
            p.validate().then_some(p)
        }
        pub fn validate(&self) -> bool {
            (0..WIDTH).contains(&self.x) && (0..HEIGHT).contains(&self.y)
        }
    }

    /// Writing mode (`W(R|E|C|V|N)`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum WritingMode {
        Replace,
        Erase,
        Complement,
        Overlay,
        Negative,
    }

    impl WritingMode {
        pub fn from_letter(b: u8) -> Option<WritingMode> {
            Some(match b {
                b'R' => WritingMode::Replace,
                b'E' => WritingMode::Erase,
                b'C' => WritingMode::Complement,
                b'V' => WritingMode::Overlay,
                b'N' => WritingMode::Negative,
                _ => return None,
            })
        }
        pub fn letter(self) -> u8 {
            match self {
                WritingMode::Replace => b'R',
                WritingMode::Erase => b'E',
                WritingMode::Complement => b'C',
                WritingMode::Overlay => b'V',
                WritingMode::Negative => b'N',
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                WritingMode::Replace => "replace",
                WritingMode::Erase => "erase",
                WritingMode::Complement => "complement",
                WritingMode::Overlay => "overlay",
                WritingMode::Negative => "negative",
            }
        }
    }

    /// One drawing operation. Public fields: re-validated by
    /// [`Op::validate`] / [`Scene::validate`] at every entry
    /// point, so a forged op cannot smuggle an out-of-space
    /// point or an over-long text run past a consumer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Op {
        Move {
            to: Point,
        },
        Line {
            to: Point,
            filled: bool,
        },
        FillBegin,
        FillEnd,
        Curve {
            points: Vec<Point>,
            closed: bool,
        },
        Text {
            text: String,
            cell_w: u8,
            cell_h: u8,
        },
        EraseScreen,
        ScreenIntensity(u8),
        WritingIntensity(u8),
        WritingPattern(u8),
        WritingMode(WritingMode),
        ReportPosition,
        DefineMacro {
            name: String,
            body: Vec<Op>,
        },
        InvokeMacro {
            name: String,
        },
    }

    fn valid_macro_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= MAX_MACRO_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }

    impl Op {
        /// Structural validity at nesting `depth` (macrograph
        /// bodies nest; the depth cap keeps a forged tree from
        /// recursing a validator off the stack).
        pub fn validate(&self, depth: usize) -> bool {
            if depth > MAX_DEPTH {
                return false;
            }
            match self {
                Op::Move { to } | Op::Line { to, .. } => to.validate(),
                Op::FillBegin | Op::FillEnd | Op::EraseScreen | Op::ReportPosition => true,
                Op::Curve { points, .. } => {
                    !points.is_empty()
                        && points.len() <= MAX_CURVE_POINTS
                        && points.iter().all(Point::validate)
                }
                Op::Text {
                    text,
                    cell_w,
                    cell_h,
                } => {
                    text.chars().count() <= MAX_TEXT_CHARS
                        && (1..=16).contains(cell_w)
                        && (1..=16).contains(cell_h)
                        && text
                            .bytes()
                            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"')
                }
                Op::ScreenIntensity(n) | Op::WritingIntensity(n) => *n <= MAX_INTENSITY,
                Op::WritingPattern(n) => *n <= MAX_PATTERN,
                Op::WritingMode(_) => true,
                Op::DefineMacro { name, body } => {
                    valid_macro_name(name)
                        && body.len() <= MAX_OPS
                        && body.iter().all(|op| op.validate(depth + 1))
                }
                Op::InvokeMacro { name } => valid_macro_name(name),
            }
        }

        /// Coordinate points this op carries (product accounting).
        /// Iterative: a forged scene nested tens of thousands of
        /// DefineMacro layers deep must not recurse the public
        /// accounting (total_points/summary) off the stack —
        /// validate()'s depth cap does not protect direct calls.
        pub fn points(&self) -> usize {
            let mut total = 0usize;
            let mut stack: Vec<&Op> = vec![self];
            while let Some(op) = stack.pop() {
                match op {
                    Op::Move { .. } | Op::Line { .. } => {
                        total = total.saturating_add(1);
                    }
                    Op::Curve { points, .. } => {
                        total = total.saturating_add(points.len());
                    }
                    Op::DefineMacro { body, .. } => stack.extend(body.iter()),
                    _ => {}
                }
                if total > MAX_POINTS {
                    return total;
                }
            }
            total
        }

        /// Ops in this subtree, nested macro bodies included,
        /// saturating above `cap` (iterative, like points()).
        fn subtree_ops(&self, cap: usize) -> usize {
            let mut total = 0usize;
            let mut stack: Vec<&Op> = vec![self];
            while let Some(op) = stack.pop() {
                total = total.saturating_add(1);
                if total > cap {
                    return total;
                }
                if let Op::DefineMacro { body, .. } = op {
                    stack.extend(body.iter());
                }
            }
            total
        }

        fn kind_name(&self) -> &'static str {
            match self {
                Op::Move { .. } => "move",
                Op::Line { .. } => "line",
                Op::FillBegin => "fill-begin",
                Op::FillEnd => "fill-end",
                Op::Curve { .. } => "curve",
                Op::Text { .. } => "text",
                Op::EraseScreen => "erase",
                Op::ScreenIntensity(_) => "screen-intensity",
                Op::WritingIntensity(_) => "writing-intensity",
                Op::WritingPattern(_) => "writing-pattern",
                Op::WritingMode(_) => "writing-mode",
                Op::ReportPosition => "report-position",
                Op::DefineMacro { .. } => "define-macro",
                Op::InvokeMacro { .. } => "invoke-macro",
            }
        }
    }

    /// A parsed scene: the op list plus where the beam ends.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Scene {
        pub ops: Vec<Op>,
        pub end: Point,
    }

    impl Scene {
        pub fn validate(&self) -> bool {
            self.end.validate()
                && self.ops.len() <= MAX_OPS
                && self.ops.iter().all(|op| op.validate(0))
                && self.total_points() <= MAX_POINTS
                && fill_balanced(&self.ops)
        }
        pub fn total_points(&self) -> usize {
            self.ops
                .iter()
                .map(Op::points)
                .fold(0usize, usize::saturating_add)
        }
        pub fn text_chars(&self) -> usize {
            self.ops
                .iter()
                .map(|op| match op {
                    Op::Text { text, .. } => text.chars().count(),
                    _ => 0,
                })
                .fold(0usize, usize::saturating_add)
        }
        /// Bounding box of every drawn point, `None` when the
        /// scene draws nothing positional.
        pub fn bbox(&self) -> Option<(Point, Point)> {
            let mut lo: Option<Point> = None;
            let mut hi: Option<Point> = None;
            let mut visit = |p: Point| {
                lo = Some(match lo {
                    None => p,
                    Some(q) => Point {
                        x: q.x.min(p.x),
                        y: q.y.min(p.y),
                    },
                });
                hi = Some(match hi {
                    None => p,
                    Some(q) => Point {
                        x: q.x.max(p.x),
                        y: q.y.max(p.y),
                    },
                });
            };
            for op in &self.ops {
                match op {
                    Op::Move { to } | Op::Line { to, .. } => visit(*to),
                    Op::Curve { points, .. } => points.iter().for_each(|p| visit(*p)),
                    _ => {}
                }
            }
            lo.zip(hi)
        }
    }

    fn fill_balanced(ops: &[Op]) -> bool {
        let mut depth: i32 = 0;
        for op in ops {
            match op {
                Op::FillBegin => {
                    depth += 1;
                    if depth > 1 {
                        return false;
                    }
                }
                Op::FillEnd => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                Op::DefineMacro { body, .. } if !fill_balanced(body) => return false,
                _ => {}
            }
        }
        depth == 0
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        cur: Point,
        points: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }
        fn bump(&mut self) -> Option<u8> {
            let b = self.peek()?;
            self.pos += 1;
            Some(b)
        }
        fn skip_separators(&mut self) {
            while matches!(self.peek(), Some(b';' | b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
        }
        /// `(...)` option body, one nesting level (`W(I(2))`),
        /// length-capped. Returns the inner bytes.
        fn options(&mut self) -> Option<&'a [u8]> {
            if self.bump()? != b'(' {
                return None;
            }
            let start = self.pos;
            let mut depth = 1usize;
            while let Some(b) = self.bump() {
                if self.pos - start > 64 {
                    return None;
                }
                match b {
                    b'(' => {
                        depth += 1;
                        if depth > 2 {
                            return None;
                        }
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(&self.bytes[start..self.pos - 1]);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        /// One signed decimal component; reports whether a sign
        /// was present (which makes the component relative).
        fn component(&mut self) -> Option<(i32, bool)> {
            let mut sign = 1i32;
            let mut signed = false;
            match self.peek() {
                Some(b'+') => {
                    signed = true;
                    self.pos += 1;
                }
                Some(b'-') => {
                    signed = true;
                    sign = -1;
                    self.pos += 1;
                }
                _ => {}
            }
            let mut value: i32 = 0;
            let mut digits = 0usize;
            while let Some(b) = self.peek() {
                if !b.is_ascii_digit() {
                    break;
                }
                digits += 1;
                if digits > 6 {
                    return None;
                }
                value = value.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
                self.pos += 1;
            }
            if digits == 0 {
                return None;
            }
            Some((value.checked_mul(sign)?, signed))
        }
        /// `[x,y]` resolved against the current position.
        fn coord(&mut self) -> Option<Point> {
            if self.bump()? != b'[' {
                return None;
            }
            let (x, x_rel) = self.component()?;
            if self.bump()? != b',' {
                return None;
            }
            let (y, y_rel) = self.component()?;
            if self.bump()? != b']' {
                return None;
            }
            let resolved = Point {
                x: if x_rel { self.cur.x.checked_add(x)? } else { x },
                y: if y_rel { self.cur.y.checked_add(y)? } else { y },
            };
            if !resolved.validate() {
                return None;
            }
            self.points = self.points.checked_add(1)?;
            if self.points > MAX_POINTS {
                return None;
            }
            Some(resolved)
        }
        fn quoted(&mut self) -> Option<String> {
            if self.bump()? != b'"' {
                return None;
            }
            let start = self.pos;
            loop {
                let b = self.bump()?;
                if b == b'"' {
                    let raw = &self.bytes[start..self.pos - 1];
                    if raw.len() > MAX_TEXT_CHARS {
                        return None;
                    }
                    return std::str::from_utf8(raw).ok().map(str::to_string);
                }
                if !(0x20..=0x7e).contains(&b) || self.pos - start > MAX_TEXT_CHARS {
                    return None;
                }
            }
        }
        /// Parse commands until end of input or (when
        /// `in_macro`) the `;` that terminates a definition.
        fn commands(&mut self, depth: usize, in_macro: bool) -> Option<Vec<Op>> {
            if depth > MAX_DEPTH {
                return None;
            }
            let mut ops: Vec<Op> = Vec::new();
            let mut filling = false;
            loop {
                // Inside a definition the terminating ';' is
                // significant, so only whitespace is skipped.
                while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    self.pos += 1;
                }
                if !in_macro {
                    self.skip_separators();
                }
                let Some(letter) = self.peek() else {
                    if in_macro {
                        return None; // unterminated definition
                    }
                    break;
                };
                if in_macro && letter == b';' {
                    self.pos += 1;
                    break;
                }
                if ops.len() >= MAX_OPS {
                    return None;
                }
                self.pos += 1;
                match letter.to_ascii_uppercase() {
                    b'P' => {
                        let to = self.coord()?;
                        self.cur = to;
                        ops.push(Op::Move { to });
                    }
                    b'V' => {
                        if self.peek() == Some(b'(') {
                            match self.options()? {
                                b"B" if !filling => {
                                    filling = true;
                                    ops.push(Op::FillBegin);
                                }
                                b"E" if filling => {
                                    filling = false;
                                    ops.push(Op::FillEnd);
                                }
                                _ => return None,
                            }
                        }
                        let mut drew = false;
                        while self.peek() == Some(b'[') {
                            if ops.len() >= MAX_OPS {
                                return None;
                            }
                            let to = self.coord()?;
                            self.cur = to;
                            ops.push(Op::Line {
                                to,
                                filled: filling,
                            });
                            drew = true;
                        }
                        if !drew && !matches!(ops.last(), Some(Op::FillBegin | Op::FillEnd)) {
                            return None;
                        }
                    }
                    b'C' => {
                        let mut closed = false;
                        if self.peek() == Some(b'(') {
                            match self.options()? {
                                b"B" => closed = true,
                                _ => return None,
                            }
                        }
                        let mut points = Vec::new();
                        while self.peek() == Some(b'[') {
                            if points.len() >= MAX_CURVE_POINTS {
                                return None;
                            }
                            let p = self.coord()?;
                            self.cur = p;
                            points.push(p);
                        }
                        if points.is_empty() {
                            return None;
                        }
                        ops.push(Op::Curve { points, closed });
                    }
                    b'T' => {
                        let (mut cell_w, mut cell_h) = (1u8, 1u8);
                        if self.peek() == Some(b'(') {
                            let opts = self.options()?;
                            // S[w,h]
                            if opts.len() < 6 || opts[0] != b'S' || opts[1] != b'[' {
                                return None;
                            }
                            let inner = std::str::from_utf8(&opts[2..]).ok()?;
                            let inner = inner.strip_suffix(']')?;
                            let (w, h) = inner.split_once(',')?;
                            cell_w = parse_small(w, 16)?;
                            cell_h = parse_small(h, 16)?;
                        }
                        let text = self.quoted()?;
                        ops.push(Op::Text {
                            text,
                            cell_w,
                            cell_h,
                        });
                    }
                    b'S' => match self.options()? {
                        b"E" => ops.push(Op::EraseScreen),
                        opts => {
                            let n = parse_intensity_option(opts)?;
                            ops.push(Op::ScreenIntensity(n));
                        }
                    },
                    b'W' => {
                        let opts = self.options()?;
                        if opts.len() == 1 {
                            ops.push(Op::WritingMode(WritingMode::from_letter(opts[0])?));
                        } else if opts.first() == Some(&b'I') {
                            ops.push(Op::WritingIntensity(parse_intensity_option(opts)?));
                        } else if opts.first() == Some(&b'P') {
                            let rest = std::str::from_utf8(&opts[1..]).ok()?;
                            ops.push(Op::WritingPattern(parse_small(rest, MAX_PATTERN)?));
                        } else {
                            return None;
                        }
                    }
                    b'R' => match self.options()? {
                        b"P" => ops.push(Op::ReportPosition),
                        _ => return None,
                    },
                    b'M' => {
                        if self.peek() != Some(b'(') {
                            return None;
                        }
                        // M("name") body ;  |  M(name)
                        let save = self.pos;
                        self.pos += 1;
                        if self.peek() == Some(b'"') {
                            let name = self.quoted()?;
                            if !valid_macro_name(&name) || self.bump()? != b')' {
                                return None;
                            }
                            let body = self.commands(depth + 1, true)?;
                            ops.push(Op::DefineMacro { name, body });
                        } else {
                            self.pos = save;
                            let opts = self.options()?;
                            let name = std::str::from_utf8(opts).ok()?;
                            if !valid_macro_name(name) {
                                return None;
                            }
                            ops.push(Op::InvokeMacro {
                                name: name.to_string(),
                            });
                        }
                    }
                    _ => return None,
                }
            }
            if filling {
                return None; // V(B) without V(E)
            }
            Some(ops)
        }
    }

    fn parse_small(text: &str, max: u8) -> Option<u8> {
        if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let value: u32 = text.parse().ok()?;
        if value > u32::from(max) {
            return None;
        }
        u8::try_from(value).ok()
    }

    /// `I(n)` or `I n` intensity option body.
    fn parse_intensity_option(opts: &[u8]) -> Option<u8> {
        if opts.first() != Some(&b'I') {
            return None;
        }
        let rest = &opts[1..];
        let rest = if rest.first() == Some(&b'(') {
            rest.strip_prefix(b"(")?.strip_suffix(b")")?
        } else {
            rest
        };
        parse_small(std::str::from_utf8(rest).ok()?, MAX_INTENSITY)
    }

    /// Parse one full ReGIS sequence, `ESC P [Ps] p … ESC \`.
    /// The beam starts at the origin; relative coordinates
    /// resolve against it as commands execute.
    pub fn parse(bytes: &[u8]) -> Option<Scene> {
        if bytes.len() < 5 || bytes.len() > MAX_DCS_BYTES {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b'P' {
            return None;
        }
        if bytes[bytes.len() - 2] != 0x1b || bytes[bytes.len() - 1] != b'\\' {
            return None;
        }
        let body = &bytes[2..bytes.len() - 2];
        let p_at = body.iter().position(|b| *b == b'p')?;
        match &body[..p_at] {
            b"" | b"0" | b"1" => {}
            _ => return None,
        }
        let mut parser = Parser {
            bytes: &body[p_at + 1..],
            pos: 0,
            cur: Point { x: 0, y: 0 },
            points: 0,
        };
        let ops = parser.commands(0, false)?;
        let scene = Scene {
            ops,
            end: parser.cur,
        };
        scene.validate().then_some(scene)
    }

    /// Canonical encode; `None` for a forged/invalid scene.
    pub fn encode(scene: &Scene) -> Option<Vec<u8>> {
        if !scene.validate() {
            return None;
        }
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"\x1bPp");
        encode_ops(&scene.ops, &mut out)?;
        out.extend_from_slice(b"\x1b\\");
        if out.len() > MAX_DCS_BYTES {
            return None;
        }
        Some(out)
    }

    fn encode_ops(ops: &[Op], out: &mut Vec<u8>) -> Option<()> {
        for op in ops {
            match op {
                Op::Move { to } => {
                    out.extend_from_slice(format!("P[{},{}]", to.x, to.y).as_bytes());
                }
                Op::Line { to, .. } => {
                    out.extend_from_slice(format!("V[{},{}]", to.x, to.y).as_bytes());
                }
                Op::FillBegin => out.extend_from_slice(b"V(B)"),
                Op::FillEnd => out.extend_from_slice(b"V(E)"),
                Op::Curve { points, closed } => {
                    out.extend_from_slice(if *closed { b"C(B)" } else { b"C" });
                    for p in points {
                        out.extend_from_slice(format!("[{},{}]", p.x, p.y).as_bytes());
                    }
                }
                Op::Text {
                    text,
                    cell_w,
                    cell_h,
                } => {
                    if *cell_w != 1 || *cell_h != 1 {
                        out.extend_from_slice(format!("T(S[{cell_w},{cell_h}])").as_bytes());
                    } else {
                        out.push(b'T');
                    }
                    out.push(b'"');
                    out.extend_from_slice(text.as_bytes());
                    out.push(b'"');
                }
                Op::EraseScreen => out.extend_from_slice(b"S(E)"),
                Op::ScreenIntensity(n) => {
                    out.extend_from_slice(format!("S(I({n}))").as_bytes());
                }
                Op::WritingIntensity(n) => {
                    out.extend_from_slice(format!("W(I({n}))").as_bytes());
                }
                Op::WritingPattern(n) => {
                    out.extend_from_slice(format!("W(P{n})").as_bytes());
                }
                Op::WritingMode(mode) => {
                    out.extend_from_slice(b"W(");
                    out.push(mode.letter());
                    out.push(b')');
                }
                Op::ReportPosition => out.extend_from_slice(b"R(P)"),
                Op::DefineMacro { name, body } => {
                    out.extend_from_slice(format!("M(\"{name}\")").as_bytes());
                    encode_ops(body, out)?;
                    out.push(b';');
                }
                Op::InvokeMacro { name } => {
                    out.extend_from_slice(format!("M({name})").as_bytes());
                }
            }
            if out.len() > MAX_DCS_BYTES {
                return None;
            }
        }
        Some(())
    }

    /// Bounded macrograph store. Redefinition replaces; the
    /// store refuses (never evicts silently) past its caps.
    #[derive(Debug, Default)]
    pub struct MacroStore {
        macros: Vec<(String, Vec<Op>)>,
    }

    /// Result of expanding a scene against the store.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Expansion {
        /// Ops with definitions consumed and invocations
        /// replaced by their (recursively expanded) bodies.
        pub ops: Vec<Op>,
        pub invocations: usize,
        pub max_depth: usize,
        /// Invocations of names the store does not hold.
        pub unknown: usize,
    }

    impl MacroStore {
        pub fn new() -> MacroStore {
            MacroStore::default()
        }
        pub fn len(&self) -> usize {
            self.macros.len()
        }
        pub fn is_empty(&self) -> bool {
            self.macros.is_empty()
        }
        /// Stored ops including nested macro bodies: counting
        /// only top-level lengths let one definition retain
        /// millions of nested ops under the store cap.
        pub fn total_ops(&self) -> usize {
            self.macros
                .iter()
                .flat_map(|(_, body)| body.iter())
                .map(|op| op.subtree_ops(MAX_STORE_OPS))
                .fold(0usize, usize::saturating_add)
        }
        pub fn get(&self, name: &str) -> Option<&[Op]> {
            self.macros
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, body)| body.as_slice())
        }
        /// Store one definition. `false` when the name/body is
        /// invalid or a cap would be exceeded.
        pub fn define(&mut self, name: &str, body: Vec<Op>) -> bool {
            if !valid_macro_name(name)
                || body.len() > MAX_OPS
                || !body.iter().all(|op| op.validate(1))
                || !fill_balanced(&body)
            {
                return false;
            }
            let replacing = self.macros.iter().position(|(n, _)| n == name);
            let old_ops = replacing.map_or(0, |i| {
                self.macros[i]
                    .1
                    .iter()
                    .map(|op| op.subtree_ops(MAX_STORE_OPS))
                    .fold(0usize, usize::saturating_add)
            });
            if replacing.is_none() && self.macros.len() >= MAX_MACROS {
                return false;
            }
            let new_ops = body
                .iter()
                .map(|op| op.subtree_ops(MAX_STORE_OPS))
                .fold(0usize, usize::saturating_add);
            if self
                .total_ops()
                .saturating_sub(old_ops)
                .saturating_add(new_ops)
                > MAX_STORE_OPS
            {
                return false;
            }
            match replacing {
                Some(i) => self.macros[i].1 = body,
                None => self.macros.push((name.to_string(), body)),
            }
            true
        }
        /// Consume a scene's definitions into the store and
        /// expand its invocations. `None` when expansion would
        /// exceed the depth or total-ops cap, or a macrograph
        /// (transitively) invokes itself — a stored scene must
        /// not be able to make the renderer loop.
        pub fn expand(&mut self, scene: &Scene) -> Option<Expansion> {
            if !scene.validate() {
                return None;
            }
            for op in &scene.ops {
                if let Op::DefineMacro { name, body } = op {
                    if !self.define(name, body.clone()) {
                        return None;
                    }
                }
            }
            let mut out = Expansion {
                ops: Vec::new(),
                invocations: 0,
                max_depth: 0,
                unknown: 0,
            };
            let mut stack: Vec<String> = Vec::new();
            self.expand_ops(&scene.ops, 0, &mut stack, &mut out)?;
            Some(out)
        }
        fn expand_ops(
            &self,
            ops: &[Op],
            depth: usize,
            stack: &mut Vec<String>,
            out: &mut Expansion,
        ) -> Option<()> {
            for op in ops {
                match op {
                    Op::DefineMacro { .. } => {}
                    Op::InvokeMacro { name } => {
                        out.invocations += 1;
                        if depth >= MAX_DEPTH || stack.iter().any(|n| n == name) {
                            return None;
                        }
                        match self.get(name) {
                            Some(body) => {
                                let body = body.to_vec();
                                out.max_depth = out.max_depth.max(depth + 1);
                                stack.push(name.clone());
                                let result = self.expand_ops(&body, depth + 1, stack, out);
                                stack.pop();
                                result?;
                            }
                            None => out.unknown += 1,
                        }
                    }
                    other => {
                        if out.ops.len() >= MAX_EXPANSION_OPS {
                            return None;
                        }
                        out.ops.push(other.clone());
                    }
                }
            }
            Some(())
        }
    }

    /// Counts/shape only: drawn text and macro names never
    /// appear.
    pub fn summary(scene: &Scene) -> String {
        let mut kinds: Vec<&'static str> = Vec::new();
        for op in &scene.ops {
            let kind = op.kind_name();
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        format!(
            "regis scene: {} op(s), {} point(s), {} text char(s), end=({},{}), kinds [{}]",
            scene.ops.len(),
            scene.total_points(),
            scene.text_chars(),
            scene.end.x,
            scene.end.y,
            kinds.join(",")
        )
    }
}

pub mod tek4014 {
    //! Tektronix 4010/4014 mode as a byte state machine.
    //! The 4014 is a storage-tube vector terminal: `GS` enters
    //! graph mode (first coordinate is a dark-vector move, the
    //! rest draw), `FS` point-plot, `ESC FS` special point
    //! plot (an intensity byte precedes each coordinate),
    //! `RS` incremental plot (single-letter pen steps), `US`
    //! returns to alpha mode, `ESC FF` erases the page,
    //! `ESC 8`–`ESC ;` select one of four character sizes and
    //! `ESC SUB` requests GIN (graphic input) crosshair
    //! coordinates. Coordinates are four bytes — HiY, LoY,
    //! HiX, LoX — five bits each (`0x20..=0x3F`), giving the
    //! 1024×780 addressable space; an optional extra byte
    //! (`0x60..=0x7F`) after HiY carries two sub-pixel bits
    //! per axis (modelled here as bits 1–0 = x, bits 3–2 = y).
    //! Feeding is chunk-split-safe: a coordinate split across
    //! PTY reads completes when its last byte arrives, and a
    //! mode byte mid-coordinate abandons the partial point
    //! (counted, never drawn at a guessed position).

    /// Addressable width (x is `0..WIDTH`).
    pub const WIDTH: u32 = 1024;
    /// Addressable height (y is `0..HEIGHT`, origin bottom-left
    /// on the tube; kept in tube coordinates here).
    pub const HEIGHT: u32 = 780;
    /// Most bytes processed from one `feed` call.
    pub const MAX_FEED_BYTES: usize = 64 * 1024;
    /// Most events returned from one `feed` call; further
    /// events still update state but are counted as dropped.
    pub const MAX_EVENTS_PER_FEED: usize = 8_192;
    /// Alpha cell width in tube units (modelled).
    pub const CHAR_W: u32 = 14;
    /// Alpha cell height in tube units (modelled).
    pub const CHAR_H: u32 = 22;
    /// Second alpha margin column (the 4014's two-column
    /// alpha layout wraps margin 1 → margin 2).
    pub const MARGIN2_X: u32 = 512;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Mode {
        Alpha,
        Graph,
        Point,
        SpecialPoint,
        Incremental,
        Gin,
    }

    impl Mode {
        pub fn name(self) -> &'static str {
            match self {
                Mode::Alpha => "alpha",
                Mode::Graph => "graph",
                Mode::Point => "point",
                Mode::SpecialPoint => "special-point",
                Mode::Incremental => "incremental",
                Mode::Gin => "gin",
            }
        }
    }

    /// One beam position; `x_frac`/`y_frac` are the extra
    /// byte's sub-pixel bits (0 when no extra byte was sent).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Beam {
        pub x: u32,
        pub y: u32,
        pub x_frac: u8,
        pub y_frac: u8,
    }

    impl Beam {
        pub fn validate(&self) -> bool {
            self.x < WIDTH && self.y < HEIGHT && self.x_frac <= 3 && self.y_frac <= 3
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        /// Alpha-mode printable byte at the beam.
        Text(u8),
        Move {
            to: Beam,
        },
        Line {
            from: Beam,
            to: Beam,
        },
        Point {
            at: Beam,
            intensity: Option<u8>,
        },
        PageErase,
        Bell,
        CharSize(u8),
        ModeChanged(Mode),
        /// `ESC SUB`: host should show crosshairs and answer
        /// with [`Tek::gin_reply`] on the user's keypress.
        GinRequest,
        /// Incremental pen step already applied to the beam.
        PenStep {
            to: Beam,
            pen_down: bool,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Pending {
        None,
        HiY(u8),
        LoY { hi_y: u8, extra: u8 },
        HiX { y: u32, extra: u8 },
        LoX { y: u32, extra: u8, hi_x: u8 },
        Intensity,
    }

    /// The terminal state. Fields are private; a forged state
    /// cannot be constructed, and every transition is bounded.
    #[derive(Debug)]
    pub struct Tek {
        mode: Mode,
        beam: Beam,
        char_size: u8,
        margin2: bool,
        dark_vector: bool,
        pen_down: bool,
        pending: Pending,
        pending_intensity: Option<u8>,
        esc_pending: bool,
        dropped_events: u64,
        dropped_bytes: u64,
        abandoned_points: u64,
        invalid_coords: u64,
        total_events: u64,
    }

    impl Default for Tek {
        fn default() -> Self {
            Tek::new()
        }
    }

    impl Tek {
        pub fn new() -> Tek {
            Tek {
                mode: Mode::Alpha,
                beam: Beam {
                    x: 0,
                    y: HEIGHT - CHAR_H,
                    x_frac: 0,
                    y_frac: 0,
                },
                char_size: 0,
                margin2: false,
                dark_vector: true,
                pen_down: false,
                pending: Pending::None,
                pending_intensity: None,
                esc_pending: false,
                dropped_events: 0,
                dropped_bytes: 0,
                abandoned_points: 0,
                invalid_coords: 0,
                total_events: 0,
            }
        }
        pub fn mode(&self) -> Mode {
            self.mode
        }
        pub fn beam(&self) -> Beam {
            self.beam
        }
        pub fn char_size(&self) -> u8 {
            self.char_size
        }
        pub fn dropped_events(&self) -> u64 {
            self.dropped_events
        }
        pub fn dropped_bytes(&self) -> u64 {
            self.dropped_bytes
        }
        pub fn abandoned_points(&self) -> u64 {
            self.abandoned_points
        }
        pub fn invalid_coords(&self) -> u64 {
            self.invalid_coords
        }
        pub fn total_events(&self) -> u64 {
            self.total_events
        }

        fn emit(&mut self, events: &mut Vec<Event>, event: Event) {
            self.total_events = self.total_events.saturating_add(1);
            if events.len() >= MAX_EVENTS_PER_FEED {
                self.dropped_events = self.dropped_events.saturating_add(1);
            } else {
                events.push(event);
            }
        }

        fn set_mode(&mut self, events: &mut Vec<Event>, mode: Mode) {
            if self.pending != Pending::None {
                self.abandoned_points = self.abandoned_points.saturating_add(1);
                self.pending = Pending::None;
                self.pending_intensity = None;
            }
            if mode == Mode::Graph {
                self.dark_vector = true;
            }
            if self.mode != mode {
                self.mode = mode;
                self.emit(events, Event::ModeChanged(mode));
            }
        }

        /// Feed one PTY chunk. Bytes past [`MAX_FEED_BYTES`]
        /// are counted and ignored, never buffered.
        pub fn feed(&mut self, bytes: &[u8]) -> Vec<Event> {
            let mut events = Vec::new();
            let take = bytes.len().min(MAX_FEED_BYTES);
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add((bytes.len() - take) as u64);
            for &b in &bytes[..take] {
                self.step(&mut events, b);
            }
            events
        }

        fn step(&mut self, events: &mut Vec<Event>, b: u8) {
            if self.esc_pending {
                self.esc_pending = false;
                match b {
                    0x0c => {
                        // ESC FF: page erase, home, alpha.
                        self.margin2 = false;
                        self.beam = Beam {
                            x: 0,
                            y: HEIGHT - CHAR_H,
                            x_frac: 0,
                            y_frac: 0,
                        };
                        self.set_mode(events, Mode::Alpha);
                        self.emit(events, Event::PageErase);
                    }
                    0x1a => {
                        self.set_mode(events, Mode::Gin);
                        self.emit(events, Event::GinRequest);
                    }
                    0x1c => self.set_mode(events, Mode::SpecialPoint),
                    b'8'..=b';' => {
                        self.char_size = b - b'8';
                        self.emit(events, Event::CharSize(self.char_size));
                    }
                    _ => {}
                }
                return;
            }
            match b {
                0x1b => {
                    self.esc_pending = true;
                    return;
                }
                0x1d => return self.set_mode(events, Mode::Graph),
                0x1c => return self.set_mode(events, Mode::Point),
                0x1e => return self.set_mode(events, Mode::Incremental),
                0x1f => return self.set_mode(events, Mode::Alpha),
                0x07 => return self.emit(events, Event::Bell),
                _ => {}
            }
            match self.mode {
                Mode::Alpha | Mode::Gin => self.alpha_step(events, b),
                Mode::Graph | Mode::Point | Mode::SpecialPoint => self.coord_step(events, b),
                Mode::Incremental => self.incremental_step(events, b),
            }
        }

        fn alpha_step(&mut self, events: &mut Vec<Event>, b: u8) {
            match b {
                0x20..=0x7e => {
                    self.emit(events, Event::Text(b));
                    self.beam.x = self.beam.x.saturating_add(CHAR_W);
                    if self.beam.x + CHAR_W > WIDTH {
                        self.new_line();
                    }
                }
                b'\r' => self.beam.x = if self.margin2 { MARGIN2_X } else { 0 },
                b'\n' | 0x0b => self.new_line(),
                b'\t' => {
                    let stops = (self.beam.x / (CHAR_W * 8)).saturating_add(1);
                    self.beam.x = (stops * CHAR_W * 8).min(WIDTH - CHAR_W);
                }
                0x08 => {
                    self.beam.x = self.beam.x.saturating_sub(CHAR_W);
                }
                _ => {}
            }
        }

        fn new_line(&mut self) {
            if self.beam.y < CHAR_H {
                // Bottom of margin 1 wraps to margin 2, and
                // bottom of margin 2 back to margin 1 (the
                // storage tube has no scroll).
                self.margin2 = !self.margin2;
                self.beam.y = HEIGHT - CHAR_H;
            } else {
                self.beam.y -= CHAR_H;
            }
            self.beam.x = if self.margin2 { MARGIN2_X } else { 0 };
        }

        fn coord_step(&mut self, events: &mut Vec<Event>, b: u8) {
            let five = |v: u8| u32::from(v & 0x1f);
            match self.pending {
                Pending::None => {
                    if self.mode == Mode::SpecialPoint && self.pending_intensity.is_none() {
                        if (0x20..=0x3f).contains(&b) {
                            self.pending_intensity = Some(b & 0x1f);
                            self.pending = Pending::Intensity;
                        } else {
                            self.invalid_coords = self.invalid_coords.saturating_add(1);
                        }
                    } else if (0x20..=0x3f).contains(&b) {
                        self.pending = Pending::HiY(b);
                    } else {
                        self.invalid_coords = self.invalid_coords.saturating_add(1);
                    }
                }
                Pending::Intensity => {
                    if (0x20..=0x3f).contains(&b) {
                        self.pending = Pending::HiY(b);
                    } else {
                        self.invalid_coords = self.invalid_coords.saturating_add(1);
                        self.pending = Pending::None;
                        self.pending_intensity = None;
                    }
                }
                Pending::HiY(hi_y) => {
                    if (0x60..=0x7f).contains(&b) {
                        self.pending = Pending::LoY {
                            hi_y,
                            extra: b & 0x0f,
                        };
                    } else if (0x20..=0x3f).contains(&b) {
                        self.pending = Pending::HiX {
                            y: (five(hi_y) << 5) | five(b),
                            extra: 0,
                        };
                    } else {
                        self.abandon();
                    }
                }
                Pending::LoY { hi_y, extra } => {
                    if (0x20..=0x3f).contains(&b) {
                        self.pending = Pending::HiX {
                            y: (five(hi_y) << 5) | five(b),
                            extra,
                        };
                    } else {
                        self.abandon();
                    }
                }
                Pending::HiX { y, extra } => {
                    if (0x20..=0x3f).contains(&b) {
                        self.pending = Pending::LoX { y, extra, hi_x: b };
                    } else {
                        self.abandon();
                    }
                }
                Pending::LoX { y, extra, hi_x } => {
                    self.pending = Pending::None;
                    if !(0x20..=0x3f).contains(&b) {
                        self.abandoned_points = self.abandoned_points.saturating_add(1);
                        self.pending_intensity = None;
                        return;
                    }
                    let to = Beam {
                        x: (five(hi_x) << 5) | five(b),
                        y,
                        x_frac: extra & 0x03,
                        y_frac: (extra >> 2) & 0x03,
                    };
                    if !to.validate() {
                        self.invalid_coords = self.invalid_coords.saturating_add(1);
                        self.pending_intensity = None;
                        return;
                    }
                    let from = self.beam;
                    self.beam = to;
                    match self.mode {
                        Mode::Graph => {
                            if self.dark_vector {
                                self.dark_vector = false;
                                self.emit(events, Event::Move { to });
                            } else {
                                self.emit(events, Event::Line { from, to });
                            }
                        }
                        _ => {
                            let intensity = self.pending_intensity.take();
                            self.emit(events, Event::Point { at: to, intensity });
                        }
                    }
                }
            }
        }

        fn abandon(&mut self) {
            self.abandoned_points = self.abandoned_points.saturating_add(1);
            self.pending = Pending::None;
            self.pending_intensity = None;
        }

        fn incremental_step(&mut self, events: &mut Vec<Event>, b: u8) {
            // Direction letters: D north, E north-east, A east,
            // I south-east, H south, J south-west, B west,
            // F north-west; P pen down, space pen up.
            let (dx, dy): (i32, i32) = match b {
                b'D' => (0, 1),
                b'E' => (1, 1),
                b'A' => (1, 0),
                b'I' => (1, -1),
                b'H' => (0, -1),
                b'J' => (-1, -1),
                b'B' => (-1, 0),
                b'F' => (-1, 1),
                b'P' => {
                    self.pen_down = true;
                    return;
                }
                b' ' => {
                    self.pen_down = false;
                    return;
                }
                _ => return,
            };
            let x = i64::from(self.beam.x) + i64::from(dx);
            let y = i64::from(self.beam.y) + i64::from(dy);
            // The beam stops at the tube edge; it never wraps.
            self.beam.x = x.clamp(0, i64::from(WIDTH - 1)) as u32;
            self.beam.y = y.clamp(0, i64::from(HEIGHT - 1)) as u32;
            let to = self.beam;
            let pen_down = self.pen_down;
            self.emit(events, Event::PenStep { to, pen_down });
        }

        /// GIN reply for a keypress at the crosshair position:
        /// HiX LoX HiY LoY, the key byte, CR. Only in GIN mode;
        /// answering returns to alpha mode. A control key byte
        /// is refused — the reply is input to the program and
        /// must not smuggle escape sequences into it.
        pub fn gin_reply(&mut self, key: u8, at: Beam) -> Option<Vec<u8>> {
            if self.mode != Mode::Gin || !at.validate() || !(0x20..=0x7e).contains(&key) {
                return None;
            }
            self.mode = Mode::Alpha;
            self.beam = at;
            let enc =
                |v: u32| -> [u8; 2] { [0x20 | ((v >> 5) as u8 & 0x1f), 0x20 | (v as u8 & 0x1f)] };
            let [hx, lx] = enc(at.x);
            let [hy, ly] = enc(at.y);
            Some(vec![hx, lx, hy, ly, key, b'\r'])
        }
    }

    /// Encode one graph-mode coordinate (HiY LoY HiX LoX).
    pub fn encode_coord(at: Beam) -> Option<[u8; 4]> {
        if !at.validate() {
            return None;
        }
        let hi = |v: u32| 0x20 | ((v >> 5) as u8 & 0x1f);
        let lo = |v: u32| 0x20 | (v as u8 & 0x1f);
        Some([hi(at.y), lo(at.y), hi(at.x), lo(at.x)])
    }

    /// Counts/shape only: typed text never appears.
    pub fn summary(tek: &Tek) -> String {
        format!(
            "tek4014: mode={}, beam=({},{}), char_size={}, events={}, dropped_events={}, dropped_bytes={}, abandoned={}, invalid={}",
            tek.mode.name(),
            tek.beam.x,
            tek.beam.y,
            tek.char_size,
            tek.total_events,
            tek.dropped_events,
            tek.dropped_bytes,
            tek.abandoned_points,
            tek.invalid_coords
        )
    }
}

pub mod kitty_color {
    //! kitty OSC 21 colour protocol: set / query / reset.
    //! Wire form: `OSC 21 ; key=value ; key=? ; key= ST` — one
    //! sequence may carry many entries. `key=?` queries (the
    //! terminal replies in the same form with the current
    //! value), `key=` with an empty value resets to the
    //! configured default, anything else sets. Keys are the
    //! named colours (`foreground`, `background`, `cursor`,
    //! `cursor_text`, `selection_background`,
    //! `selection_foreground`), palette entries `color0` …
    //! `color255`, and `transparent_background_color1` … `8`.
    //! Values are `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa` or
    //! the X11 forms `rgb:r/g/b` / `rgba:r/g/b/a` with 1–4
    //! hex digits per component, scaled to 8 bits the X11 way
    //! (a component is repeated to fill the byte range, so
    //! `f` is 255 and `8` is 136, never 8). `host_osc.rs`
    //! covers the older OSC 10/11/12/17/19 single-colour
    //! sequences; nothing modelled OSC 21's batched form.
    //! Unknown keys and malformed values refuse the whole
    //! sequence: applying half a palette would leave the
    //! program and the terminal disagreeing about colours
    //! with no error either side can see.

    /// Largest accepted OSC payload, in bytes.
    pub const MAX_OSC_BYTES: usize = 4_096;
    /// Most entries in one sequence.
    pub const MAX_ENTRIES: usize = 64;
    /// Most distinct keys the store retains (6 named + 256
    /// palette + 8 transparent-background).
    pub const MAX_KEYS: usize = 6 + 256 + 8;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum ColorKey {
        Foreground,
        Background,
        Cursor,
        CursorText,
        SelectionBackground,
        SelectionForeground,
        Palette(u8),
        TransparentBackground(u8),
    }

    impl ColorKey {
        pub fn parse(name: &str) -> Option<ColorKey> {
            Some(match name {
                "foreground" => ColorKey::Foreground,
                "background" => ColorKey::Background,
                "cursor" => ColorKey::Cursor,
                "cursor_text" => ColorKey::CursorText,
                "selection_background" => ColorKey::SelectionBackground,
                "selection_foreground" => ColorKey::SelectionForeground,
                _ => {
                    if let Some(rest) = name.strip_prefix("transparent_background_color") {
                        let n: u32 = parse_index(rest)?;
                        if !(1..=8).contains(&n) {
                            return None;
                        }
                        ColorKey::TransparentBackground(n as u8)
                    } else if let Some(rest) = name.strip_prefix("color") {
                        let n: u32 = parse_index(rest)?;
                        if n > 255 {
                            return None;
                        }
                        ColorKey::Palette(n as u8)
                    } else {
                        return None;
                    }
                }
            })
        }
        pub fn name(self) -> String {
            match self {
                ColorKey::Foreground => "foreground".to_string(),
                ColorKey::Background => "background".to_string(),
                ColorKey::Cursor => "cursor".to_string(),
                ColorKey::CursorText => "cursor_text".to_string(),
                ColorKey::SelectionBackground => "selection_background".to_string(),
                ColorKey::SelectionForeground => "selection_foreground".to_string(),
                ColorKey::Palette(n) => format!("color{n}"),
                ColorKey::TransparentBackground(n) => {
                    format!("transparent_background_color{n}")
                }
            }
        }
        pub fn validate(&self) -> bool {
            match self {
                ColorKey::TransparentBackground(n) => (1..=8).contains(n),
                _ => true,
            }
        }
    }

    fn parse_index(text: &str) -> Option<u32> {
        if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // No leading zeros: `color01` is a different spelling
        // of a key the program may also set as `color1`, and
        // accepting both invites split-brain state.
        if text.len() > 1 && text.starts_with('0') {
            return None;
        }
        text.parse().ok()
    }

    /// One RGBA colour; alpha 255 is opaque.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Color {
        pub r: u8,
        pub g: u8,
        pub b: u8,
        pub a: u8,
    }

    impl Color {
        pub fn rgb(r: u8, g: u8, b: u8) -> Color {
            Color { r, g, b, a: 255 }
        }
        /// Parse `#rgb[a]`, `#rrggbb[aa]`, `rgb:r/g/b`,
        /// `rgba:r/g/b/a`. Anything else is refused.
        pub fn parse(spec: &str) -> Option<Color> {
            if let Some(hex) = spec.strip_prefix('#') {
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let nibble = |i: usize| -> Option<u8> {
                    let c = hex.as_bytes().get(i)?;
                    let v = (*c as char).to_digit(16)? as u8;
                    Some((v << 4) | v)
                };
                let byte =
                    |i: usize| -> Option<u8> { u8::from_str_radix(hex.get(i..i + 2)?, 16).ok() };
                return Some(match hex.len() {
                    3 => Color::rgb(nibble(0)?, nibble(1)?, nibble(2)?),
                    4 => Color {
                        r: nibble(0)?,
                        g: nibble(1)?,
                        b: nibble(2)?,
                        a: nibble(3)?,
                    },
                    6 => Color::rgb(byte(0)?, byte(2)?, byte(4)?),
                    8 => Color {
                        r: byte(0)?,
                        g: byte(2)?,
                        b: byte(4)?,
                        a: byte(6)?,
                    },
                    _ => return None,
                });
            }
            let (rest, alpha) = if let Some(rest) = spec.strip_prefix("rgba:") {
                (rest, true)
            } else if let Some(rest) = spec.strip_prefix("rgb:") {
                (rest, false)
            } else {
                return None;
            };
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != if alpha { 4 } else { 3 } {
                return None;
            }
            let component = |text: &str| -> Option<u8> {
                if text.is_empty() || text.len() > 4 || !text.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                let value = u32::from_str_radix(text, 16).ok()?;
                let max = (1u32 << (4 * text.len())) - 1;
                // X11 scaling: value/max of full intensity,
                // rounded, in checked integer arithmetic.
                Some(((value * 255 + max / 2) / max) as u8)
            };
            Some(Color {
                r: component(parts[0])?,
                g: component(parts[1])?,
                b: component(parts[2])?,
                a: if alpha { component(parts[3])? } else { 255 },
            })
        }
        /// Canonical `#rrggbb`, or `#rrggbbaa` when translucent.
        pub fn encode(self) -> String {
            if self.a == 255 {
                format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
            } else {
                format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Entry {
        Set { key: ColorKey, color: Color },
        Query { key: ColorKey },
        Reset { key: ColorKey },
    }

    impl Entry {
        pub fn key(&self) -> ColorKey {
            match self {
                Entry::Set { key, .. } | Entry::Query { key } | Entry::Reset { key } => *key,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Request {
        pub entries: Vec<Entry>,
    }

    impl Request {
        pub fn validate(&self) -> bool {
            self.entries.len() <= MAX_ENTRIES && self.entries.iter().all(|e| e.key().validate())
        }
    }

    /// Parse one full sequence: `ESC ] 21 ; …` terminated by
    /// BEL or ST. Duplicate keys are kept in order; applying
    /// resolves them last-wins, matching how a program that
    /// emits a palette then a correction expects to be read.
    pub fn parse(bytes: &[u8]) -> Option<Request> {
        if bytes.len() < 6 || bytes.len() > MAX_OSC_BYTES {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b']' {
            return None;
        }
        let body = if bytes[bytes.len() - 1] == 0x07 {
            &bytes[2..bytes.len() - 1]
        } else if bytes[bytes.len() - 2] == 0x1b && bytes[bytes.len() - 1] == b'\\' {
            &bytes[2..bytes.len() - 2]
        } else {
            return None;
        };
        let text = std::str::from_utf8(body).ok()?;
        let rest = crate::proof2::split_osc_command(text)
            .filter(|(command, _)| *command == 21)
            .map(|(_, rest)| rest)?;
        if rest.is_empty() {
            return None;
        }
        let mut entries = Vec::new();
        for part in rest.split(';') {
            if entries.len() >= MAX_ENTRIES || part.is_empty() {
                return None;
            }
            let (key, value) = part.split_once('=')?;
            let key = ColorKey::parse(key)?;
            entries.push(match value {
                "?" => Entry::Query { key },
                "" => Entry::Reset { key },
                spec => Entry::Set {
                    key,
                    color: Color::parse(spec)?,
                },
            });
        }
        let request = Request { entries };
        request.validate().then_some(request)
    }

    /// Canonical encode of a request (queries as `key=?`,
    /// resets as `key=`).
    pub fn encode(request: &Request) -> Option<Vec<u8>> {
        if !request.validate() || request.entries.is_empty() {
            return None;
        }
        let mut out = String::from("\x1b]21");
        for entry in &request.entries {
            out.push(';');
            out.push_str(&entry.key().name());
            out.push('=');
            match entry {
                Entry::Set { color, .. } => out.push_str(&color.encode()),
                Entry::Query { .. } => out.push('?'),
                Entry::Reset { .. } => {}
            }
        }
        out.push_str("\x1b\\");
        if out.len() > MAX_OSC_BYTES {
            return None;
        }
        Some(out.into_bytes())
    }

    /// Current colour overrides. A reset removes the override
    /// (the host's configured default shows through again);
    /// querying an unset key is counted as unanswered rather
    /// than answered with a guessed colour.
    #[derive(Debug, Default)]
    pub struct ColorStore {
        colors: Vec<(ColorKey, Color)>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApplyReport {
        pub set: usize,
        pub reset: usize,
        pub queried: usize,
        /// Entries that actually changed the store.
        pub changed: usize,
        /// Queries for keys with no override set.
        pub unanswered: usize,
        /// Reply sequence for the answered queries, if any.
        pub reply: Option<Vec<u8>>,
    }

    impl ColorStore {
        pub fn new() -> ColorStore {
            ColorStore::default()
        }
        pub fn len(&self) -> usize {
            self.colors.len()
        }
        pub fn is_empty(&self) -> bool {
            self.colors.is_empty()
        }
        pub fn get(&self, key: ColorKey) -> Option<Color> {
            if !key.validate() {
                return None;
            }
            self.colors.iter().find(|(k, _)| *k == key).map(|(_, c)| *c)
        }
        /// Apply a request in order. `None` for a forged
        /// request; the store is then untouched.
        pub fn apply(&mut self, request: &Request) -> Option<ApplyReport> {
            if !request.validate() {
                return None;
            }
            let mut report = ApplyReport {
                set: 0,
                reset: 0,
                queried: 0,
                changed: 0,
                unanswered: 0,
                reply: None,
            };
            let mut answers: Vec<Entry> = Vec::new();
            for entry in &request.entries {
                match entry {
                    Entry::Set { key, color } => {
                        report.set += 1;
                        match self.colors.iter_mut().find(|(k, _)| k == key) {
                            Some((_, existing)) => {
                                if *existing != *color {
                                    *existing = *color;
                                    report.changed += 1;
                                }
                            }
                            None => {
                                if self.colors.len() >= MAX_KEYS {
                                    return None;
                                }
                                self.colors.push((*key, *color));
                                report.changed += 1;
                            }
                        }
                    }
                    Entry::Reset { key } => {
                        report.reset += 1;
                        if let Some(i) = self.colors.iter().position(|(k, _)| k == key) {
                            self.colors.remove(i);
                            report.changed += 1;
                        }
                    }
                    Entry::Query { key } => {
                        report.queried += 1;
                        match self.get(*key) {
                            Some(color) => answers.push(Entry::Set { key: *key, color }),
                            None => report.unanswered += 1,
                        }
                    }
                }
            }
            if !answers.is_empty() {
                report.reply = encode(&Request { entries: answers });
            }
            Some(report)
        }
        pub fn clear(&mut self) {
            self.colors.clear();
        }
    }

    /// Counts/shape only.
    pub fn summary(store: &ColorStore) -> String {
        let palette = store
            .colors
            .iter()
            .filter(|(k, _)| matches!(k, ColorKey::Palette(_)))
            .count();
        format!(
            "kitty OSC 21 store: {} override(s), {} palette, {} named/other",
            store.colors.len(),
            palette,
            store.colors.len() - palette
        )
    }
}

pub mod iterm2_host {
    //! OSC 1337 host commands (the non-image half).
    //! `image_plan.rs` parses `OSC 1337;File=…` and
    //! `shell_integration.rs` handles `CurrentDir=` /
    //! `RemoteHost=`; the rest of the iTerm2/WezTerm host
    //! vocabulary was unmodelled:
    //! - `SetUserVar=name=<base64>` — shell-published variables
    //!   the host may show in titles/status (WezTerm shares
    //!   this form).
    //! - `SetMark` — a scrollback mark at the cursor.
    //! - `RequestAttention=yes|no|fireworks`.
    //! - `ClearScrollback`, `StealFocus`, `SetProfile=name`.
    //! - `CopyToClipboard=name` … `EndCopy` — capture program
    //!   output into a named clipboard/pasteboard.
    //! - `ReportCellSize` — query; the host replies
    //!   `OSC 1337;ReportCellSize=<h>;<w>;<scale>`.
    //! - `ShellIntegrationVersion=<n>`.
    //! Every one of these is program output asking the host to
    //! act outside the grid, so application is policy-gated:
    //! user variables, marks, version reports and cell-size
    //! queries are allowed by default; attention, focus
    //! stealing, scrollback clearing, profile switching and
    //! clipboard capture are denied unless the host opted in.
    //! Denials are reported, never silent. `File=`,
    //! `CurrentDir=` and `RemoteHost=` refuse here so each
    //! command has exactly one parser in the crate.

    use crate::graphics::base64_decode_capped;

    /// Largest accepted OSC payload, in bytes.
    pub const MAX_OSC_BYTES: usize = 16 * 1024;
    /// Longest user-variable name, in characters.
    pub const MAX_VAR_NAME: usize = 64;
    /// Largest decoded user-variable value, in bytes.
    pub const MAX_VAR_VALUE: usize = 4_096;
    /// Most user variables retained.
    pub const MAX_VARS: usize = 64;
    /// Product cap on retained variable name+value bytes.
    pub const MAX_VARS_BYTES: usize = 64 * 1024;
    /// Longest profile / clipboard name, in characters.
    pub const MAX_NAME: usize = 64;
    /// Most bytes one clipboard capture may retain.
    pub const MAX_CAPTURE_BYTES: usize = 256 * 1024;
    /// Highest shell-integration version accepted.
    pub const MAX_VERSION: u32 = 10_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Attention {
        Yes,
        No,
        Fireworks,
    }

    impl Attention {
        pub fn name(self) -> &'static str {
            match self {
                Attention::Yes => "yes",
                Attention::No => "no",
                Attention::Fireworks => "fireworks",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum HostCommand {
        SetUserVar { name: String, value: String },
        SetMark,
        RequestAttention(Attention),
        ClearScrollback,
        StealFocus,
        SetProfile { name: String },
        CopyToClipboard { name: String },
        EndCopy,
        ReportCellSize,
        ShellIntegrationVersion(u32),
    }

    impl HostCommand {
        pub fn kind_name(&self) -> &'static str {
            match self {
                HostCommand::SetUserVar { .. } => "set-user-var",
                HostCommand::SetMark => "set-mark",
                HostCommand::RequestAttention(_) => "request-attention",
                HostCommand::ClearScrollback => "clear-scrollback",
                HostCommand::StealFocus => "steal-focus",
                HostCommand::SetProfile { .. } => "set-profile",
                HostCommand::CopyToClipboard { .. } => "copy-to-clipboard",
                HostCommand::EndCopy => "end-copy",
                HostCommand::ReportCellSize => "report-cell-size",
                HostCommand::ShellIntegrationVersion(_) => "shell-integration-version",
            }
        }
        pub fn validate(&self) -> bool {
            match self {
                HostCommand::SetUserVar { name, value } => {
                    valid_var_name(name)
                        && value.len() <= MAX_VAR_VALUE
                        && value.chars().all(|c| !c.is_control() || c == '\t')
                }
                HostCommand::SetProfile { name } | HostCommand::CopyToClipboard { name } => {
                    valid_host_name(name)
                }
                HostCommand::ShellIntegrationVersion(n) => *n <= MAX_VERSION,
                _ => true,
            }
        }
    }

    fn valid_var_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= MAX_VAR_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    }

    fn valid_host_name(name: &str) -> bool {
        // Profile/clipboard names are host-side identifiers; a
        // program-supplied path or control sequence must never
        // reach a filesystem or a title bar through one.
        !name.is_empty()
            && name.len() <= MAX_NAME
            && !name.contains("..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
            && !name.starts_with(['.', ' '])
    }

    /// Parse one full sequence: `ESC ] 1337 ; …` terminated by
    /// BEL or ST.
    pub fn parse(bytes: &[u8]) -> Option<HostCommand> {
        if bytes.len() < 8 || bytes.len() > MAX_OSC_BYTES {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b']' {
            return None;
        }
        let body = if bytes[bytes.len() - 1] == 0x07 {
            &bytes[2..bytes.len() - 1]
        } else if bytes[bytes.len() - 2] == 0x1b && bytes[bytes.len() - 1] == b'\\' {
            &bytes[2..bytes.len() - 2]
        } else {
            return None;
        };
        let text = std::str::from_utf8(body).ok()?;
        let rest = crate::proof2::split_osc_command(text)
            .filter(|(command, _)| *command == 1337)
            .map(|(_, rest)| rest)?;
        let command = if let Some(var) = rest.strip_prefix("SetUserVar=") {
            let (name, encoded) = var.split_once('=')?;
            if !valid_var_name(name) {
                return None;
            }
            // An empty value unsets the variable (both iTerm2
            // and WezTerm treat it that way); it is not valid
            // base64 for a zero-length string in some encoders,
            // so accept it explicitly.
            let value = if encoded.is_empty() {
                String::new()
            } else {
                let decoded = base64_decode_capped(encoded, MAX_VAR_VALUE).ok()?;
                String::from_utf8(decoded).ok()?
            };
            HostCommand::SetUserVar {
                name: name.to_string(),
                value,
            }
        } else if let Some(value) = rest.strip_prefix("RequestAttention=") {
            HostCommand::RequestAttention(match value {
                "yes" => Attention::Yes,
                "no" => Attention::No,
                "fireworks" => Attention::Fireworks,
                _ => return None,
            })
        } else if let Some(name) = rest.strip_prefix("SetProfile=") {
            if !valid_host_name(name) {
                return None;
            }
            HostCommand::SetProfile {
                name: name.to_string(),
            }
        } else if let Some(name) = rest.strip_prefix("CopyToClipboard=") {
            if !valid_host_name(name) {
                return None;
            }
            HostCommand::CopyToClipboard {
                name: name.to_string(),
            }
        } else if let Some(version) = rest.strip_prefix("ShellIntegrationVersion=") {
            if version.is_empty()
                || version.len() > 5
                || !version.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let n: u32 = version.parse().ok()?;
            if n > MAX_VERSION {
                return None;
            }
            HostCommand::ShellIntegrationVersion(n)
        } else {
            match rest {
                "SetMark" => HostCommand::SetMark,
                "ClearScrollback" => HostCommand::ClearScrollback,
                "StealFocus" => HostCommand::StealFocus,
                "EndCopy" => HostCommand::EndCopy,
                "ReportCellSize" => HostCommand::ReportCellSize,
                // File=/CurrentDir=/RemoteHost= belong to
                // image_plan.rs / shell_integration.rs.
                _ => return None,
            }
        };
        command.validate().then_some(command)
    }

    /// Host opt-ins. Default is the conservative set described
    /// in the module docs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Policy {
        pub allow_user_vars: bool,
        pub allow_attention: bool,
        pub allow_clear_scrollback: bool,
        pub allow_focus_steal: bool,
        pub allow_profile_change: bool,
        pub allow_clipboard_capture: bool,
    }

    impl Default for Policy {
        fn default() -> Self {
            Policy {
                allow_user_vars: true,
                allow_attention: false,
                allow_clear_scrollback: false,
                allow_focus_steal: false,
                allow_profile_change: false,
                allow_clipboard_capture: false,
            }
        }
    }

    /// Cell metrics for the `ReportCellSize` reply. Validated
    /// at use: a forged zero/NaN-ish metric must not produce a
    /// reply a program then divides by.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct CellMetrics {
        pub height_px: f32,
        pub width_px: f32,
        pub scale: f32,
    }

    impl CellMetrics {
        pub fn validate(&self) -> bool {
            [self.height_px, self.width_px, self.scale]
                .iter()
                .all(|v| v.is_finite() && *v > 0.0 && *v <= 1_000.0)
        }
        pub fn reply(&self) -> Option<Vec<u8>> {
            if !self.validate() {
                return None;
            }
            Some(
                format!(
                    "\x1b]1337;ReportCellSize={:.2};{:.2};{:.2}\x1b\\",
                    self.height_px, self.width_px, self.scale
                )
                .into_bytes(),
            )
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Outcome {
        Applied,
        /// Policy refused; the string names the gate.
        Denied(&'static str),
        /// Bytes to write back to the program.
        Reply(Vec<u8>),
        /// A clipboard capture finished; bytes go to the host
        /// clipboard, never into a summary.
        ClipboardReady {
            name: String,
            bytes: Vec<u8>,
        },
        /// Structurally invalid command or state (e.g. EndCopy
        /// with no capture running).
        Invalid(&'static str),
    }

    #[derive(Debug, Default)]
    pub struct HostState {
        user_vars: Vec<(String, String)>,
        marks: u64,
        attention: Option<Attention>,
        shell_integration_version: Option<u32>,
        capture: Option<(String, Vec<u8>)>,
        capture_truncated: bool,
        applied: u64,
        denied: u64,
    }

    impl HostState {
        pub fn new() -> HostState {
            HostState::default()
        }
        pub fn user_var(&self, name: &str) -> Option<&str> {
            self.user_vars
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }
        pub fn user_var_count(&self) -> usize {
            self.user_vars.len()
        }
        pub fn marks(&self) -> u64 {
            self.marks
        }
        pub fn attention(&self) -> Option<Attention> {
            self.attention
        }
        pub fn shell_integration_version(&self) -> Option<u32> {
            self.shell_integration_version
        }
        pub fn capturing(&self) -> bool {
            self.capture.is_some()
        }
        pub fn capture_truncated(&self) -> bool {
            self.capture_truncated
        }
        pub fn applied(&self) -> u64 {
            self.applied
        }
        pub fn denied(&self) -> u64 {
            self.denied
        }

        fn vars_bytes(&self) -> usize {
            self.user_vars
                .iter()
                .map(|(n, v)| n.len() + v.len())
                .fold(0usize, usize::saturating_add)
        }

        /// Feed program output while a clipboard capture is
        /// running. Returns bytes retained; past the cap the
        /// capture is marked truncated and excess is dropped,
        /// never buffered.
        pub fn feed_capture(&mut self, bytes: &[u8]) -> usize {
            let Some((_, buf)) = &mut self.capture else {
                return 0;
            };
            let room = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
            let take = bytes.len().min(room);
            buf.extend_from_slice(&bytes[..take]);
            if take < bytes.len() {
                self.capture_truncated = true;
            }
            take
        }

        pub fn apply(
            &mut self,
            command: &HostCommand,
            policy: &Policy,
            metrics: Option<CellMetrics>,
        ) -> Outcome {
            if !command.validate() {
                return Outcome::Invalid("invalid host command");
            }
            let deny = |state: &mut HostState, gate: &'static str| {
                state.denied = state.denied.saturating_add(1);
                Outcome::Denied(gate)
            };
            let outcome = match command {
                HostCommand::SetUserVar { name, value } => {
                    if !policy.allow_user_vars {
                        return deny(self, "user vars disabled");
                    }
                    if value.is_empty() {
                        self.user_vars.retain(|(n, _)| n != name);
                    } else {
                        let replacing = self.user_vars.iter().position(|(n, _)| n == name);
                        let old = replacing
                            .map_or(0, |i| self.user_vars[i].0.len() + self.user_vars[i].1.len());
                        if replacing.is_none() && self.user_vars.len() >= MAX_VARS {
                            return Outcome::Invalid("too many user variables");
                        }
                        if self.vars_bytes() - old + name.len() + value.len() > MAX_VARS_BYTES {
                            return Outcome::Invalid("user variables exceed byte cap");
                        }
                        match replacing {
                            Some(i) => self.user_vars[i].1 = value.clone(),
                            None => self.user_vars.push((name.clone(), value.clone())),
                        }
                    }
                    Outcome::Applied
                }
                HostCommand::SetMark => {
                    self.marks = self.marks.saturating_add(1);
                    Outcome::Applied
                }
                HostCommand::RequestAttention(attention) => {
                    if !policy.allow_attention {
                        return deny(self, "attention requests disabled");
                    }
                    self.attention = match attention {
                        Attention::No => None,
                        other => Some(*other),
                    };
                    Outcome::Applied
                }
                HostCommand::ClearScrollback => {
                    if !policy.allow_clear_scrollback {
                        return deny(self, "clear-scrollback disabled");
                    }
                    Outcome::Applied
                }
                HostCommand::StealFocus => {
                    if !policy.allow_focus_steal {
                        return deny(self, "focus stealing disabled");
                    }
                    Outcome::Applied
                }
                HostCommand::SetProfile { .. } => {
                    if !policy.allow_profile_change {
                        return deny(self, "profile switching disabled");
                    }
                    Outcome::Applied
                }
                HostCommand::CopyToClipboard { name } => {
                    if !policy.allow_clipboard_capture {
                        return deny(self, "clipboard capture disabled");
                    }
                    if self.capture.is_some() {
                        return Outcome::Invalid("clipboard capture already running");
                    }
                    self.capture = Some((name.clone(), Vec::new()));
                    self.capture_truncated = false;
                    Outcome::Applied
                }
                HostCommand::EndCopy => match self.capture.take() {
                    Some((name, bytes)) => Outcome::ClipboardReady { name, bytes },
                    None => return Outcome::Invalid("EndCopy with no capture running"),
                },
                HostCommand::ReportCellSize => match metrics.and_then(|m| m.reply()) {
                    Some(reply) => Outcome::Reply(reply),
                    None => return Outcome::Invalid("no valid cell metrics"),
                },
                HostCommand::ShellIntegrationVersion(n) => {
                    self.shell_integration_version = Some(*n);
                    Outcome::Applied
                }
            };
            self.applied = self.applied.saturating_add(1);
            outcome
        }
    }

    /// Counts/shape only: variable names/values and captured
    /// bytes never appear.
    pub fn summary(state: &HostState) -> String {
        format!(
            "iterm2 host: {} user var(s) ({} byte(s)), {} mark(s), attention={}, version={}, capturing={}, applied={}, denied={}",
            state.user_vars.len(),
            state.vars_bytes(),
            state.marks,
            state.attention.map_or("none", Attention::name),
            state
                .shell_integration_version
                .map_or("none".to_string(), |n| n.to_string()),
            state.capturing(),
            state.applied,
            state.denied
        )
    }
}

pub mod legacy_recordings {
    //! Pre-asciinema session recordings: typescript + ttyrec.
    //! `recording.rs` / `cast_playback.rs` cover asciicast v2.
    //! Two older formats are still what `script` and `ttyrec`
    //! write on every Unix box:
    //! - **typescript + timing file** (util-linux `script`):
    //!   the typescript is the raw output stream wrapped in
    //!   `Script started on …` / `Script done on …` banner
    //!   lines; the timing file has one `delay bytecount`
    //!   line per chunk (delay in decimal seconds), with an
    //!   optional third stream field (`o` output, `i` input,
    //!   `s` signal, `h` header) in multi-stream logs.
    //!   `scriptreplay` pairs them; so does [`pair_typescript`],
    //!   tolerating the byte-count mismatches real logs have
    //!   (trailing bytes become one final frame, over-claimed
    //!   counts truncate the last frame) and reporting them.
    //! - **ttyrec**: a binary stream of 12-byte little-endian
    //!   headers (`sec`, `usec`, `len` as u32) each followed
    //!   by `len` payload bytes.
    //! Both parse into [`Frame`]s under caps — a claimed `len`
    //! is never pre-allocated, only checked against the bytes
    //! actually present — and share one playback planner
    //! (speed scaling, idle capping, seek) plus a ttyrec
    //! encoder for conversion. Input-stream frames are kept
    //! out of playback plans by default: a recording's input
    //! side is keystrokes, and keystrokes include passwords.

    /// Largest accepted recording / typescript, in bytes.
    pub const MAX_RECORDING_BYTES: usize = 16 * 1024 * 1024;
    /// Largest accepted timing file, in bytes.
    pub const MAX_TIMING_BYTES: usize = 4 * 1024 * 1024;
    /// Most frames retained from one recording.
    pub const MAX_FRAMES: usize = 200_000;
    /// Largest single frame payload, in bytes.
    pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
    /// Longest single delay accepted, in microseconds (1 h).
    pub const MAX_DELAY_US: u64 = 3_600_000_000;
    /// Longest total duration accepted, in microseconds (7 d).
    pub const MAX_DURATION_US: u64 = 7 * 24 * 3_600_000_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Stream {
        Output,
        Input,
        Signal,
        Header,
    }

    impl Stream {
        pub fn name(self) -> &'static str {
            match self {
                Stream::Output => "output",
                Stream::Input => "input",
                Stream::Signal => "signal",
                Stream::Header => "header",
            }
        }
        fn from_letter(b: u8) -> Option<Stream> {
            Some(match b.to_ascii_lowercase() {
                b'o' => Stream::Output,
                b'i' => Stream::Input,
                b's' => Stream::Signal,
                b'h' => Stream::Header,
                _ => return None,
            })
        }
    }

    /// One timestamped chunk. `at_us` is offset from the first
    /// frame. Public fields: re-validated by consumers.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Frame {
        pub at_us: u64,
        pub stream: Stream,
        pub data: Vec<u8>,
    }

    impl Frame {
        pub fn validate(&self) -> bool {
            self.at_us <= MAX_DURATION_US && self.data.len() <= MAX_FRAME_BYTES
        }
    }

    fn validate_frames(frames: &[Frame]) -> bool {
        frames.len() <= MAX_FRAMES
            && frames.iter().all(Frame::validate)
            && frames
                .iter()
                .map(|f| f.data.len())
                .fold(0usize, usize::saturating_add)
                <= MAX_RECORDING_BYTES
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TimingEntry {
        pub delay_us: u64,
        pub bytes: usize,
        pub stream: Stream,
    }

    /// Parse a decimal-seconds delay (`12`, `0.5`, `1.234567`)
    /// into microseconds with integer arithmetic only — a
    /// float parse of hostile text is how `1e30` becomes a
    /// duration. More than 6 fractional digits truncate.
    fn parse_delay_us(text: &str) -> Option<u64> {
        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => (w, f),
            None => (text, ""),
        };
        if whole.is_empty()
            || whole.len() > 7
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || frac.len() > 9
            || !frac.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let whole_us = whole.parse::<u64>().ok()?.checked_mul(1_000_000)?;
        let mut frac_us: u64 = 0;
        let mut scale: u64 = 100_000;
        for digit in frac.bytes().take(6) {
            frac_us += u64::from(digit - b'0') * scale;
            scale /= 10;
        }
        let total = whole_us.checked_add(frac_us)?;
        (total <= MAX_DELAY_US).then_some(total)
    }

    /// Parse a timing file. Blank lines are skipped; any
    /// malformed line refuses the file (a half-parsed timing
    /// file replays a session at wrong speeds silently).
    pub fn parse_timing(text: &str) -> Option<Vec<TimingEntry>> {
        if text.len() > MAX_TIMING_BYTES {
            return None;
        }
        let mut entries = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if entries.len() >= MAX_FRAMES {
                return None;
            }
            let mut fields = line.split_whitespace();
            let delay_us = parse_delay_us(fields.next()?)?;
            let bytes_text = fields.next()?;
            if bytes_text.len() > 9 || !bytes_text.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let bytes: usize = bytes_text.parse().ok()?;
            if bytes > MAX_FRAME_BYTES {
                return None;
            }
            let stream = match fields.next() {
                None => Stream::Output,
                Some(tag) if tag.len() == 1 => Stream::from_letter(tag.as_bytes()[0])?,
                Some(_) => return None,
            };
            if fields.next().is_some() {
                return None;
            }
            entries.push(TimingEntry {
                delay_us,
                bytes,
                stream,
            });
        }
        Some(entries)
    }

    /// Strip the `Script started on …` / `Script done on …`
    /// banners (either may be absent in a truncated log) and
    /// return the raw stream. The banner line itself is
    /// length-capped so a typescript that is one giant line
    /// starting with the banner text is not eaten whole.
    pub fn typescript_body(bytes: &[u8]) -> Option<&[u8]> {
        if bytes.len() > MAX_RECORDING_BYTES {
            return None;
        }
        let mut body = bytes;
        if body.starts_with(b"Script started on ") {
            let nl = body.iter().take(512).position(|b| *b == b'\n')?;
            body = &body[nl + 1..];
        }
        // Footer: last line, when it is a banner.
        let trimmed = match body.last() {
            Some(b'\n') => &body[..body.len() - 1],
            _ => body,
        };
        if let Some(start) = trimmed
            .windows(b"Script done on ".len())
            .rposition(|w| w == b"Script done on ")
        {
            let at_line_start = start == 0 || trimmed[start - 1] == b'\n';
            let footer_len = trimmed.len() - start;
            if at_line_start && footer_len <= 512 {
                body = &trimmed[..start];
            }
        }
        Some(body)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PairedRecording {
        pub frames: Vec<Frame>,
        /// Typescript bytes no timing entry accounted for
        /// (emitted as one final frame).
        pub trailing_bytes: usize,
        /// Bytes timing entries claimed past the typescript's
        /// end (the last frame was truncated).
        pub overclaimed_bytes: usize,
        pub duration_us: u64,
    }

    /// Pair a typescript with its timing entries into frames.
    /// Only output-stream entries consume typescript bytes;
    /// other streams become empty marker frames at their
    /// timestamps (their payloads live in separate logs).
    pub fn pair_typescript(typescript: &[u8], timing: &[TimingEntry]) -> Option<PairedRecording> {
        if timing.len() > MAX_FRAMES {
            return None;
        }
        let body = typescript_body(typescript)?;
        let mut frames: Vec<Frame> = Vec::new();
        let mut at_us: u64 = 0;
        let mut offset: usize = 0;
        let mut overclaimed: usize = 0;
        for entry in timing {
            at_us = at_us.checked_add(entry.delay_us)?;
            if at_us > MAX_DURATION_US {
                return None;
            }
            if entry.stream != Stream::Output {
                frames.push(Frame {
                    at_us,
                    stream: entry.stream,
                    data: Vec::new(),
                });
                continue;
            }
            let available = body.len().saturating_sub(offset);
            let take = entry.bytes.min(available);
            overclaimed = overclaimed.saturating_add(entry.bytes - take);
            frames.push(Frame {
                at_us,
                stream: Stream::Output,
                data: body[offset..offset + take].to_vec(),
            });
            offset += take;
        }
        let trailing = body.len() - offset;
        if trailing > 0 {
            if frames.len() >= MAX_FRAMES {
                return None;
            }
            // Trailing bytes may exceed one frame's cap; chunk
            // them at the same timestamp.
            let mut rest = &body[offset..];
            while !rest.is_empty() {
                if frames.len() >= MAX_FRAMES {
                    return None;
                }
                let take = rest.len().min(MAX_FRAME_BYTES);
                frames.push(Frame {
                    at_us,
                    stream: Stream::Output,
                    data: rest[..take].to_vec(),
                });
                rest = &rest[take..];
            }
        }
        if !validate_frames(&frames) {
            return None;
        }
        Some(PairedRecording {
            duration_us: at_us,
            frames,
            trailing_bytes: trailing,
            overclaimed_bytes: overclaimed,
        })
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TtyrecRecording {
        pub frames: Vec<Frame>,
        pub duration_us: u64,
        /// Frames whose timestamp went backwards (clamped to
        /// the previous frame's time in the plan).
        pub non_monotonic: usize,
    }

    /// Parse a ttyrec stream. A truncated final header or
    /// payload refuses the file; `usec` past one second is
    /// normalised (some writers emit it) with checked math.
    pub fn parse_ttyrec(bytes: &[u8]) -> Option<TtyrecRecording> {
        if bytes.len() > MAX_RECORDING_BYTES {
            return None;
        }
        let mut frames: Vec<Frame> = Vec::new();
        let mut pos = 0usize;
        let mut first_us: Option<u64> = None;
        let mut last_us: u64 = 0;
        let mut non_monotonic = 0usize;
        while pos < bytes.len() {
            if frames.len() >= MAX_FRAMES || bytes.len() - pos < 12 {
                return None;
            }
            let word = |at: usize| -> u32 {
                u32::from_le_bytes([
                    bytes[pos + at],
                    bytes[pos + at + 1],
                    bytes[pos + at + 2],
                    bytes[pos + at + 3],
                ])
            };
            let (sec, usec, len) = (word(0), word(4), word(8));
            let len = usize::try_from(len).ok()?;
            if len > MAX_FRAME_BYTES {
                return None;
            }
            pos += 12;
            if bytes.len() - pos < len {
                return None;
            }
            let stamp_us = u64::from(sec)
                .checked_mul(1_000_000)?
                .checked_add(u64::from(usec))?;
            let first = *first_us.get_or_insert(stamp_us);
            let mut at_us = stamp_us.saturating_sub(first);
            if stamp_us < first || at_us < last_us {
                non_monotonic += 1;
                at_us = last_us;
            }
            if at_us > MAX_DURATION_US {
                return None;
            }
            last_us = at_us;
            frames.push(Frame {
                at_us,
                stream: Stream::Output,
                data: bytes[pos..pos + len].to_vec(),
            });
            pos += len;
        }
        if !validate_frames(&frames) {
            return None;
        }
        Some(TtyrecRecording {
            duration_us: last_us,
            frames,
            non_monotonic,
        })
    }

    /// Encode frames as ttyrec (epoch base 0). Input-stream
    /// frames are omitted unless `include_input` — converting
    /// a recording must not quietly start carrying keystrokes.
    pub fn encode_ttyrec(frames: &[Frame], include_input: bool) -> Option<Vec<u8>> {
        if !validate_frames(frames) {
            return None;
        }
        let mut out: Vec<u8> = Vec::new();
        for frame in frames {
            if frame.stream == Stream::Input && !include_input {
                continue;
            }
            if frame.stream == Stream::Signal || frame.stream == Stream::Header {
                continue;
            }
            let sec = u32::try_from(frame.at_us / 1_000_000).ok()?;
            let usec = u32::try_from(frame.at_us % 1_000_000).ok()?;
            let len = u32::try_from(frame.data.len()).ok()?;
            for word in [sec, usec, len] {
                out.extend_from_slice(&word.to_le_bytes());
            }
            out.extend_from_slice(&frame.data);
            if out.len() > MAX_RECORDING_BYTES {
                return None;
            }
        }
        Some(out)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PlaybackOptions {
        /// Speed in permille: 1000 = real time. 100–10_000.
        pub speed_permille: u32,
        /// Longest idle gap to actually wait, in microseconds;
        /// longer gaps are capped (0 = no cap).
        pub idle_cap_us: u64,
        /// Skip frames before this offset.
        pub seek_us: u64,
        pub include_input: bool,
    }

    impl Default for PlaybackOptions {
        fn default() -> Self {
            PlaybackOptions {
                speed_permille: 1000,
                idle_cap_us: 0,
                seek_us: 0,
                include_input: false,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PlannedFrame {
        pub index: usize,
        /// Wait before showing this frame, after speed/idle
        /// adjustments.
        pub wait_us: u64,
        pub bytes: usize,
        pub stream: Stream,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PlaybackPlan {
        pub frames: Vec<PlannedFrame>,
        pub total_wait_us: u64,
        pub skipped: usize,
        pub idle_capped_us: u64,
    }

    /// Plan playback. Waits are `gap * 1000 / speed` in
    /// checked integer math, idle-capped before scaling.
    pub fn plan_playback(frames: &[Frame], options: &PlaybackOptions) -> Option<PlaybackPlan> {
        if !validate_frames(frames) || !(100..=10_000).contains(&options.speed_permille) {
            return None;
        }
        let mut plan = PlaybackPlan {
            frames: Vec::new(),
            total_wait_us: 0,
            skipped: 0,
            idle_capped_us: 0,
        };
        let mut prev_at: Option<u64> = None;
        for (index, frame) in frames.iter().enumerate() {
            if frame.at_us < options.seek_us
                || (frame.stream == Stream::Input && !options.include_input)
            {
                plan.skipped += 1;
                continue;
            }
            let gap = prev_at.map_or(0, |prev| frame.at_us.saturating_sub(prev));
            let capped = if options.idle_cap_us > 0 && gap > options.idle_cap_us {
                plan.idle_capped_us = plan
                    .idle_capped_us
                    .saturating_add(gap - options.idle_cap_us);
                options.idle_cap_us
            } else {
                gap
            };
            let wait_us = capped
                .checked_mul(1000)?
                .checked_div(u64::from(options.speed_permille))?;
            plan.total_wait_us = plan.total_wait_us.checked_add(wait_us)?;
            prev_at = Some(frame.at_us);
            plan.frames.push(PlannedFrame {
                index,
                wait_us,
                bytes: frame.data.len(),
                stream: frame.stream,
            });
        }
        Some(plan)
    }

    /// Counts/shape only: payload bytes never appear.
    pub fn summary(frames: &[Frame]) -> String {
        let bytes: usize = frames
            .iter()
            .map(|f| f.data.len())
            .fold(0usize, usize::saturating_add);
        let input = frames.iter().filter(|f| f.stream == Stream::Input).count();
        let duration = frames.last().map_or(0, |f| f.at_us);
        format!(
            "legacy recording: {} frame(s), {} byte(s), {} input frame(s), duration {} us",
            frames.len(),
            bytes,
            input,
            duration
        )
    }
}

pub mod dec_hardware {
    //! DEC hardware controls: LEDs, bell volumes, answerback.
    //! The sequences a VT could use to reach the physical
    //! terminal, none of which the crate modelled (`mode_report.rs`
    //! names keyboard-lock/local-echo modes but locks nothing;
    //! `announce.rs` queues bell *events* with no volume or
    //! rate policy):
    //! - DECLL `CSI Ps q` — keyboard LEDs: 0 clears all,
    //!   1 Num Lock, 2 Caps Lock, 3 Scroll Lock; several
    //!   parameters may appear in one sequence.
    //! - DECSWBV `CSI Ps SP t` / DECSMBV `CSI Ps SP u` —
    //!   warning-bell and margin-bell volume, 0 (off) to 8.
    //! - Bell policy: BEL is program output, so it is
    //!   rate-limited and coalesced, with a visual-bell plan
    //!   for hosts that flash instead of beeping; the margin
    //!   bell fires once per line when typing crosses the
    //!   margin column.
    //! - ENQ answerback: the string the terminal types back
    //!   on `ENQ` (0x05) is host-configured only — there is
    //!   deliberately no parser here that lets program output
    //!   set it, because a settable answerback is a stored
    //!   command-injection payload — and replies are
    //!   rate-limited so a program cannot make the terminal
    //!   flood its own input.
    //! [`Hardware::feed`] scans a chunk for these sequences
    //! (chunk-split-safe for the short CSI forms) and applies
    //! them; everything else is ignored, not retained.

    /// Highest bell volume (`CSI Ps SP t/u`).
    pub const MAX_VOLUME: u8 = 8;
    /// Most bytes processed from one `feed` call.
    pub const MAX_FEED_BYTES: usize = 64 * 1024;
    /// Most events returned from one `feed` call.
    pub const MAX_EVENTS_PER_FEED: usize = 1_024;
    /// Longest answerback string, in bytes.
    pub const MAX_ANSWERBACK: usize = 64;
    /// Default minimum interval between audible/visual bells.
    pub const DEFAULT_BELL_INTERVAL_MS: u64 = 250;
    /// Default minimum interval between answerback replies.
    pub const DEFAULT_ANSWERBACK_INTERVAL_MS: u64 = 1_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Led {
        NumLock,
        CapsLock,
        ScrollLock,
    }

    impl Led {
        pub fn from_param(v: u32) -> Option<Led> {
            Some(match v {
                1 => Led::NumLock,
                2 => Led::CapsLock,
                3 => Led::ScrollLock,
                _ => return None,
            })
        }
        pub fn param(self) -> u32 {
            match self {
                Led::NumLock => 1,
                Led::CapsLock => 2,
                Led::ScrollLock => 3,
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                Led::NumLock => "num-lock",
                Led::CapsLock => "caps-lock",
                Led::ScrollLock => "scroll-lock",
            }
        }
        fn bit(self) -> u8 {
            1 << (self.param() - 1)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BellKind {
        Warning,
        Margin,
    }

    impl BellKind {
        pub fn name(self) -> &'static str {
            match self {
                BellKind::Warning => "warning",
                BellKind::Margin => "margin",
            }
        }
    }

    /// Parse one DECLL sequence `CSI Ps ; … q`. Returns the
    /// LED operations in order (`None` in the vec = clear
    /// all). A parameter outside 0–3 refuses the sequence.
    pub fn parse_decll(bytes: &[u8]) -> Option<Vec<Option<Led>>> {
        let params = parse_csi(bytes, b'q', None)?;
        if params.is_empty() || params.len() > 8 {
            return None;
        }
        let mut ops = Vec::new();
        for param in params {
            match param {
                0 => ops.push(None),
                v => ops.push(Some(Led::from_param(v)?)),
            }
        }
        Some(ops)
    }

    /// Parse `CSI Ps SP t` (warning) / `CSI Ps SP u` (margin).
    pub fn parse_bell_volume(bytes: &[u8]) -> Option<(BellKind, u8)> {
        let (params, final_byte) = if bytes.last() == Some(&b't') {
            (parse_csi(bytes, b't', Some(b' '))?, b't')
        } else {
            (parse_csi(bytes, b'u', Some(b' '))?, b'u')
        };
        if params.len() != 1 || params[0] > u32::from(MAX_VOLUME) {
            return None;
        }
        let kind = if final_byte == b't' {
            BellKind::Warning
        } else {
            BellKind::Margin
        };
        Some((kind, params[0] as u8))
    }

    /// Strict `ESC [ params [intermediate] final` parser for
    /// the short hardware sequences. Empty parameter slots
    /// refuse (these sequences have no meaningful default).
    fn parse_csi(bytes: &[u8], final_byte: u8, intermediate: Option<u8>) -> Option<Vec<u32>> {
        if bytes.len() < 4 || bytes.len() > 32 {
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
                if body.iter().any(|b| (0x20..=0x2f).contains(b)) {
                    return None;
                }
            }
        }
        if body.is_empty() {
            return Some(Vec::new());
        }
        let mut params = Vec::new();
        for slot in body.split(|b| *b == b';') {
            if params.len() >= 8 || slot.is_empty() || slot.len() > 3 {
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
            }
            params.push(value);
        }
        Some(params)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BellAction {
        Audible {
            volume: u8,
        },
        Visual,
        /// Inside the rate-limit window: counted, not rung.
        Coalesced,
        /// Volume 0 and visual bell off.
        Suppressed,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Event {
        LedsChanged {
            lit: Vec<Led>,
        },
        VolumeChanged {
            kind: BellKind,
            volume: u8,
        },
        Bell(BellAction),
        /// Answerback bytes to write to the program.
        Answerback(Vec<u8>),
    }

    /// Hardware state plus host policy. Time is supplied by
    /// the caller (`now_ms`, monotonic) so the policy is
    /// deterministic under test.
    #[derive(Debug)]
    pub struct Hardware {
        leds: u8,
        warning_volume: u8,
        margin_volume: u8,
        visual_bell: bool,
        bell_interval_ms: u64,
        last_bell_ms: Option<u64>,
        bells_rung: u64,
        bells_coalesced: u64,
        margin_column: Option<u32>,
        margin_rung_this_line: bool,
        answerback: Option<Vec<u8>>,
        answerback_interval_ms: u64,
        last_answerback_ms: Option<u64>,
        answerbacks_sent: u64,
        answerbacks_suppressed: u64,
        pending: Vec<u8>,
        dropped_events: u64,
    }

    impl Default for Hardware {
        fn default() -> Self {
            Hardware::new()
        }
    }

    impl Hardware {
        pub fn new() -> Hardware {
            Hardware {
                leds: 0,
                warning_volume: 4,
                margin_volume: 4,
                visual_bell: false,
                bell_interval_ms: DEFAULT_BELL_INTERVAL_MS,
                last_bell_ms: None,
                bells_rung: 0,
                bells_coalesced: 0,
                margin_column: None,
                margin_rung_this_line: false,
                answerback: None,
                answerback_interval_ms: DEFAULT_ANSWERBACK_INTERVAL_MS,
                last_answerback_ms: None,
                answerbacks_sent: 0,
                answerbacks_suppressed: 0,
                pending: Vec::new(),
                dropped_events: 0,
            }
        }
        pub fn lit_leds(&self) -> Vec<Led> {
            [Led::NumLock, Led::CapsLock, Led::ScrollLock]
                .into_iter()
                .filter(|led| self.leds & led.bit() != 0)
                .collect()
        }
        pub fn volume(&self, kind: BellKind) -> u8 {
            match kind {
                BellKind::Warning => self.warning_volume,
                BellKind::Margin => self.margin_volume,
            }
        }
        pub fn set_visual_bell(&mut self, on: bool) {
            self.visual_bell = on;
        }
        pub fn set_bell_interval_ms(&mut self, ms: u64) {
            self.bell_interval_ms = ms.min(60_000);
        }
        /// Margin-bell column (0-based); `None` disables it.
        pub fn set_margin_column(&mut self, column: Option<u32>) {
            self.margin_column = column.filter(|c| *c <= 10_000);
            self.margin_rung_this_line = false;
        }
        pub fn bells_rung(&self) -> u64 {
            self.bells_rung
        }
        pub fn bells_coalesced(&self) -> u64 {
            self.bells_coalesced
        }
        pub fn answerbacks_sent(&self) -> u64 {
            self.answerbacks_sent
        }
        pub fn answerbacks_suppressed(&self) -> u64 {
            self.answerbacks_suppressed
        }
        pub fn dropped_events(&self) -> u64 {
            self.dropped_events
        }

        /// Host-only answerback configuration. Printable ASCII
        /// plus CR, length-capped; `None`/empty disables ENQ
        /// replies entirely (the safe default).
        pub fn set_answerback(&mut self, text: Option<&str>) -> bool {
            match text {
                None => {
                    self.answerback = None;
                    true
                }
                Some(text) => {
                    if text.is_empty()
                        || text.len() > MAX_ANSWERBACK
                        || !text
                            .bytes()
                            .all(|b| (0x20..=0x7e).contains(&b) || b == b'\r')
                    {
                        return false;
                    }
                    self.answerback = Some(text.as_bytes().to_vec());
                    true
                }
            }
        }
        pub fn answerback_enabled(&self) -> bool {
            self.answerback.is_some()
        }

        fn ring(&mut self, kind: BellKind, now_ms: u64) -> BellAction {
            let volume = self.volume(kind);
            if volume == 0 && !self.visual_bell {
                return BellAction::Suppressed;
            }
            if let Some(last) = self.last_bell_ms {
                if now_ms.saturating_sub(last) < self.bell_interval_ms {
                    self.bells_coalesced = self.bells_coalesced.saturating_add(1);
                    return BellAction::Coalesced;
                }
            }
            self.last_bell_ms = Some(now_ms);
            self.bells_rung = self.bells_rung.saturating_add(1);
            if self.visual_bell {
                BellAction::Visual
            } else {
                BellAction::Audible { volume }
            }
        }

        /// A BEL from program output.
        pub fn on_bell(&mut self, now_ms: u64) -> BellAction {
            self.ring(BellKind::Warning, now_ms)
        }

        /// Cursor reached `column` while typing; rings the
        /// margin bell once per line. Call
        /// [`Hardware::on_new_line`] at line boundaries.
        pub fn on_cursor_column(&mut self, column: u32, now_ms: u64) -> Option<BellAction> {
            let margin = self.margin_column?;
            if column < margin || self.margin_rung_this_line {
                return None;
            }
            self.margin_rung_this_line = true;
            Some(self.ring(BellKind::Margin, now_ms))
        }
        pub fn on_new_line(&mut self) {
            self.margin_rung_this_line = false;
        }

        /// An ENQ from program output. `None` when answerback
        /// is disabled or inside the rate-limit window.
        pub fn on_enq(&mut self, now_ms: u64) -> Option<Vec<u8>> {
            let reply = self.answerback.clone()?;
            if let Some(last) = self.last_answerback_ms {
                if now_ms.saturating_sub(last) < self.answerback_interval_ms {
                    self.answerbacks_suppressed = self.answerbacks_suppressed.saturating_add(1);
                    return None;
                }
            }
            self.last_answerback_ms = Some(now_ms);
            self.answerbacks_sent = self.answerbacks_sent.saturating_add(1);
            Some(reply)
        }

        fn emit(&mut self, events: &mut Vec<Event>, event: Event) {
            if events.len() >= MAX_EVENTS_PER_FEED {
                self.dropped_events = self.dropped_events.saturating_add(1);
            } else {
                events.push(event);
            }
        }

        /// Scan one chunk for DECLL / bell-volume sequences,
        /// BEL and ENQ, applying each. A CSI split across
        /// chunks is held in a bounded pending buffer; an
        /// over-long or malformed CSI is dropped, never
        /// retained.
        pub fn feed(&mut self, bytes: &[u8], now_ms: u64) -> Vec<Event> {
            let mut events = Vec::new();
            let take = bytes.len().min(MAX_FEED_BYTES);
            let mut buf = std::mem::take(&mut self.pending);
            buf.extend_from_slice(&bytes[..take]);
            let mut i = 0usize;
            while i < buf.len() {
                match buf[i] {
                    0x07 => {
                        let action = self.on_bell(now_ms);
                        self.emit(&mut events, Event::Bell(action));
                        i += 1;
                    }
                    0x05 => {
                        if let Some(reply) = self.on_enq(now_ms) {
                            self.emit(&mut events, Event::Answerback(reply));
                        }
                        i += 1;
                    }
                    0x1b if buf.get(i + 1) == Some(&b'[') => {
                        // Find the final byte within the bound.
                        let mut j = i + 2;
                        let mut complete = false;
                        while j < buf.len() && j - i <= 32 {
                            if (0x40..=0x7e).contains(&buf[j]) {
                                complete = true;
                                break;
                            }
                            j += 1;
                        }
                        if !complete {
                            if buf.len() - i > 32 {
                                i += 1; // over-long: drop the ESC
                                continue;
                            }
                            break; // wait for the rest
                        }
                        let seq = &buf[i..=j];
                        if let Some(ops) = parse_decll(seq) {
                            for op in ops {
                                match op {
                                    None => self.leds = 0,
                                    Some(led) => self.leds |= led.bit(),
                                }
                            }
                            let lit = self.lit_leds();
                            self.emit(&mut events, Event::LedsChanged { lit });
                        } else if let Some((kind, volume)) = parse_bell_volume(seq) {
                            match kind {
                                BellKind::Warning => self.warning_volume = volume,
                                BellKind::Margin => self.margin_volume = volume,
                            }
                            self.emit(&mut events, Event::VolumeChanged { kind, volume });
                        }
                        i = j + 1;
                    }
                    _ => i += 1,
                }
            }
            self.pending = buf[i..].to_vec();
            if self.pending.len() > 32 {
                self.pending.clear();
            }
            events
        }
    }

    /// Counts/shape only: the answerback string never appears.
    pub fn summary(hw: &Hardware) -> String {
        let leds: Vec<&str> = hw.lit_leds().iter().map(|l| l.name()).collect();
        format!(
            "dec hardware: leds [{}], warning_volume={}, margin_volume={}, visual_bell={}, bells_rung={}, bells_coalesced={}, answerback={}, answerbacks_sent={}, suppressed={}",
            leds.join(","),
            hw.warning_volume,
            hw.margin_volume,
            hw.visual_bell,
            hw.bells_rung,
            hw.bells_coalesced,
            if hw.answerback_enabled() { "on" } else { "off" },
            hw.answerbacks_sent,
            hw.answerbacks_suppressed
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- regis ----

    #[test]
    fn regis_parses_basic_scene() {
        let scene = regis::parse(b"\x1bPpS(E)P[10,20]V[110,20][110,120]T\"hi\"\x1b\\").unwrap();
        assert_eq!(scene.ops.len(), 5);
        assert_eq!(scene.end, regis::Point { x: 110, y: 120 });
        assert_eq!(scene.text_chars(), 2);
        let (lo, hi) = scene.bbox().unwrap();
        assert_eq!((lo.x, lo.y, hi.x, hi.y), (10, 20, 110, 120));
    }

    #[test]
    fn regis_relative_coords_resolve() {
        let scene = regis::parse(b"\x1bP0pP[100,100]V[+50,-25]\x1b\\").unwrap();
        assert_eq!(scene.end, regis::Point { x: 150, y: 75 });
    }

    #[test]
    fn regis_refuses_out_of_space_and_bad_framing() {
        assert!(regis::parse(b"\x1bPpP[800,0]\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpP[0,480]\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpP[-1,+0]\x1b\\").is_none());
        assert!(regis::parse(b"P[1,1]").is_none());
        assert!(regis::parse(b"\x1bP2pP[1,1]\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpL(A\"x\")\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpP[999999,1]\x1b\\").is_none());
    }

    #[test]
    fn regis_fill_pairing_enforced() {
        let ok = regis::parse(b"\x1bPpV(B)[0,0][10,0][10,10]V(E)\x1b\\").unwrap();
        assert!(matches!(ok.ops[1], regis::Op::Line { filled: true, .. }));
        assert!(regis::parse(b"\x1bPpV(B)[0,0]\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpV(E)\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpV(B)V(B)V(E)V(E)\x1b\\").is_none());
    }

    #[test]
    fn regis_writing_and_screen_options() {
        let scene = regis::parse(b"\x1bPpW(I(2))W(P3)W(C)S(I(1))R(P)C(B)[1,1][2,2]\x1b\\").unwrap();
        assert!(scene.ops.contains(&regis::Op::WritingIntensity(2)));
        assert!(scene.ops.contains(&regis::Op::WritingPattern(3)));
        assert!(scene
            .ops
            .contains(&regis::Op::WritingMode(regis::WritingMode::Complement)));
        assert!(scene.ops.contains(&regis::Op::ScreenIntensity(1)));
        assert!(regis::parse(b"\x1bPpW(I(9))\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpW(Z)\x1b\\").is_none());
    }

    #[test]
    fn regis_text_size_and_caps() {
        let scene = regis::parse(b"\x1bPpT(S[2,3])\"abc\"\x1b\\").unwrap();
        assert!(matches!(
            scene.ops[0],
            regis::Op::Text {
                cell_w: 2,
                cell_h: 3,
                ..
            }
        ));
        assert!(regis::parse(b"\x1bPpT(S[0,3])\"abc\"\x1b\\").is_none());
        assert!(regis::parse(b"\x1bPpT\"unterminated\x1b\\").is_none());
    }

    #[test]
    fn regis_round_trip() {
        let scene = regis::parse(b"\x1bPpS(E)P[1,2]V[3,4]C[5,6][7,8]T\"x\"W(R)\x1b\\").unwrap();
        let encoded = regis::encode(&scene).unwrap();
        assert_eq!(regis::parse(&encoded).unwrap(), scene);
    }

    #[test]
    fn regis_macro_define_invoke_expand() {
        let scene = regis::parse(b"\x1bPpM(\"box\")P[0,0]V[10,0];M(box)M(box)\x1b\\").unwrap();
        let mut store = regis::MacroStore::new();
        let expansion = store.expand(&scene).unwrap();
        assert_eq!(expansion.invocations, 2);
        assert_eq!(expansion.ops.len(), 4);
        assert_eq!(expansion.unknown, 0);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn regis_macro_recursion_refused() {
        let scene = regis::parse(b"\x1bPpM(\"a\")M(a);M(a)\x1b\\").unwrap();
        let mut store = regis::MacroStore::new();
        assert!(store.expand(&scene).is_none());
        let scene = regis::parse(b"\x1bPpM(\"a\")M(b);M(\"b\")M(a);M(a)\x1b\\").unwrap();
        assert!(store.expand(&scene).is_none());
    }

    #[test]
    fn regis_macro_unknown_counted_and_caps() {
        let scene = regis::parse(b"\x1bPpM(nope)\x1b\\").unwrap();
        let mut store = regis::MacroStore::new();
        let expansion = store.expand(&scene).unwrap();
        assert_eq!(expansion.unknown, 1);
        assert!(expansion.ops.is_empty());
        assert!(!store.define("bad name!", vec![]));
        assert!(regis::parse(b"\x1bPpM(\"a\")P[1,1]\x1b\\").is_none());
    }

    #[test]
    fn regis_forged_scene_refused() {
        let forged = regis::Scene {
            ops: vec![regis::Op::Move {
                to: regis::Point { x: -5, y: 0 },
            }],
            end: regis::Point { x: 0, y: 0 },
        };
        assert!(!forged.validate());
        assert!(regis::encode(&forged).is_none());
    }

    // ---- tek4014 ----

    fn tek_coord(x: u32, y: u32) -> [u8; 4] {
        tek4014::encode_coord(tek4014::Beam {
            x,
            y,
            x_frac: 0,
            y_frac: 0,
        })
        .unwrap()
    }

    #[test]
    fn tek_graph_move_then_line() {
        let mut tek = tek4014::Tek::new();
        let mut bytes = vec![0x1d];
        bytes.extend_from_slice(&tek_coord(100, 200));
        bytes.extend_from_slice(&tek_coord(300, 400));
        let events = tek.feed(&bytes);
        assert!(matches!(events[0], tek4014::Event::ModeChanged(_)));
        assert!(matches!(events[1], tek4014::Event::Move { .. }));
        match events[2] {
            tek4014::Event::Line { from, to } => {
                assert_eq!((from.x, from.y), (100, 200));
                assert_eq!((to.x, to.y), (300, 400));
            }
            other => panic!("expected line, got {other:?}"),
        }
    }

    #[test]
    fn tek_coord_split_across_chunks() {
        let mut tek = tek4014::Tek::new();
        tek.feed(&[0x1d]);
        let coord = tek_coord(512, 384);
        assert!(tek.feed(&coord[..2]).is_empty());
        let events = tek.feed(&coord[2..]);
        assert_eq!(events.len(), 1);
        assert_eq!((tek.beam().x, tek.beam().y), (512, 384));
    }

    #[test]
    fn tek_extra_byte_subpixel() {
        let mut tek = tek4014::Tek::new();
        tek.feed(&[0x1c]); // point plot
                           // HiY, extra (x_frac=1, y_frac=2), LoY, HiX, LoX
        let coord = tek_coord(64, 96);
        let bytes = [coord[0], 0x60 | (2 << 2) | 1, coord[1], coord[2], coord[3]];
        let events = tek.feed(&bytes);
        match events[0] {
            tek4014::Event::Point { at, intensity } => {
                assert_eq!((at.x, at.y, at.x_frac, at.y_frac), (64, 96, 1, 2));
                assert_eq!(intensity, None);
            }
            other => panic!("expected point, got {other:?}"),
        }
    }

    #[test]
    fn tek_special_point_intensity() {
        let mut tek = tek4014::Tek::new();
        tek.feed(b"\x1b\x1c");
        assert_eq!(tek.mode(), tek4014::Mode::SpecialPoint);
        let mut bytes = vec![0x20 | 17];
        bytes.extend_from_slice(&tek_coord(10, 10));
        let events = tek.feed(&bytes);
        assert!(matches!(
            events[0],
            tek4014::Event::Point {
                intensity: Some(17),
                ..
            }
        ));
    }

    #[test]
    fn tek_incremental_pen_and_edge_clamp() {
        let mut tek = tek4014::Tek::new();
        tek.feed(&[0x1e]);
        let events = tek.feed(b"PAAE");
        assert_eq!(events.len(), 3);
        assert!(matches!(
            events[0],
            tek4014::Event::PenStep { pen_down: true, .. }
        ));
        // Beam starts near the top; north steps clamp at HEIGHT-1.
        tek.feed(b"DDDDDDDDDDDDDDDDDDDD");
        assert_eq!(tek.beam().y, tek4014::HEIGHT - 1);
    }

    #[test]
    fn tek_alpha_page_erase_and_char_size() {
        let mut tek = tek4014::Tek::new();
        let events = tek.feed(b"hi\x1b9");
        assert!(matches!(events[0], tek4014::Event::Text(b'h')));
        assert!(matches!(events[2], tek4014::Event::CharSize(1)));
        let events = tek.feed(b"\x1b\x0c");
        assert!(events.contains(&tek4014::Event::PageErase));
        assert_eq!(tek.mode(), tek4014::Mode::Alpha);
    }

    #[test]
    fn tek_mode_byte_abandons_partial_coord() {
        let mut tek = tek4014::Tek::new();
        tek.feed(&[0x1d]);
        let coord = tek_coord(1, 1);
        tek.feed(&coord[..3]);
        tek.feed(&[0x1f]);
        assert_eq!(tek.abandoned_points(), 1);
        assert_eq!(tek.mode(), tek4014::Mode::Alpha);
    }

    #[test]
    fn tek_gin_reply_round_trip() {
        let mut tek = tek4014::Tek::new();
        let events = tek.feed(b"\x1b\x1a");
        assert!(events.contains(&tek4014::Event::GinRequest));
        let at = tek4014::Beam {
            x: 100,
            y: 200,
            x_frac: 0,
            y_frac: 0,
        };
        let reply = tek.gin_reply(b'x', at).unwrap();
        assert_eq!(reply.len(), 6);
        assert_eq!(reply[4], b'x');
        assert_eq!(tek.mode(), tek4014::Mode::Alpha);
        // Not in GIN mode any more; control keys refused too.
        assert!(tek.gin_reply(b'x', at).is_none());
    }

    #[test]
    fn tek_invalid_coord_counted_not_drawn() {
        let mut tek = tek4014::Tek::new();
        tek.feed(&[0x1c]);
        // y = 1023 exceeds HEIGHT (encode_coord refuses it,
        // so hand-build HiY LoY HiX LoX).
        let events = tek.feed(&[0x3f, 0x3f, 0x20, 0x20]);
        assert!(events.is_empty());
        assert_eq!(tek.invalid_coords(), 1);
    }

    // ---- kitty_color ----

    #[test]
    fn kitty_color_parse_set_query_reset() {
        let req =
            kitty_color::parse(b"\x1b]21;foreground=#ff8000;color1=?;background=\x1b\\").unwrap();
        assert_eq!(req.entries.len(), 3);
        assert!(matches!(req.entries[1], kitty_color::Entry::Query { .. }));
        assert!(matches!(req.entries[2], kitty_color::Entry::Reset { .. }));
        let bel = kitty_color::parse(b"\x1b]21;cursor=#f00\x07").unwrap();
        assert_eq!(bel.entries.len(), 1);
    }

    #[test]
    fn kitty_color_specs() {
        assert_eq!(
            kitty_color::Color::parse("#f80"),
            Some(kitty_color::Color::rgb(255, 136, 0))
        );
        assert_eq!(
            kitty_color::Color::parse("rgb:f/8/0"),
            Some(kitty_color::Color::rgb(255, 136, 0))
        );
        assert_eq!(
            kitty_color::Color::parse("rgb:ffff/0000/8080"),
            Some(kitty_color::Color::rgb(255, 0, 128))
        );
        assert_eq!(kitty_color::Color::parse("#ff800080").unwrap().a, 128);
        assert_eq!(
            kitty_color::Color::parse("rgba:ff/00/00/80").unwrap().a,
            128
        );
        assert!(kitty_color::Color::parse("red").is_none());
        assert!(kitty_color::Color::parse("#ff80zz").is_none());
        assert!(kitty_color::Color::parse("rgb:ff/00").is_none());
    }

    #[test]
    fn kitty_color_keys() {
        assert_eq!(
            kitty_color::ColorKey::parse("color255"),
            Some(kitty_color::ColorKey::Palette(255))
        );
        assert!(kitty_color::ColorKey::parse("color256").is_none());
        assert!(kitty_color::ColorKey::parse("color01").is_none());
        assert!(kitty_color::ColorKey::parse("transparent_background_color8").is_some());
        assert!(kitty_color::ColorKey::parse("transparent_background_color9").is_none());
        assert!(kitty_color::ColorKey::parse("blink").is_none());
    }

    #[test]
    fn kitty_color_store_apply_and_reply() {
        let mut store = kitty_color::ColorStore::new();
        let req = kitty_color::parse(b"\x1b]21;foreground=#112233;color9=?\x1b\\").unwrap();
        let report = store.apply(&req).unwrap();
        assert_eq!((report.set, report.queried, report.unanswered), (1, 1, 1));
        assert!(report.reply.is_none());
        let req = kitty_color::parse(b"\x1b]21;foreground=?\x1b\\").unwrap();
        let report = store.apply(&req).unwrap();
        assert_eq!(
            report.reply.unwrap(),
            b"\x1b]21;foreground=#112233\x1b\\".to_vec()
        );
        // Re-setting the same colour is not a change; reset is.
        let req = kitty_color::parse(b"\x1b]21;foreground=#112233\x1b\\").unwrap();
        assert_eq!(store.apply(&req).unwrap().changed, 0);
        let req = kitty_color::parse(b"\x1b]21;foreground=\x1b\\").unwrap();
        assert_eq!(store.apply(&req).unwrap().changed, 1);
        assert!(store.is_empty());
    }

    #[test]
    fn kitty_color_refuses_whole_sequence_on_bad_entry() {
        assert!(kitty_color::parse(b"\x1b]21;foreground=#fff;bogus=#fff\x1b\\").is_none());
        assert!(kitty_color::parse(b"\x1b]21;\x1b\\").is_none());
        assert!(kitty_color::parse(b"\x1b]21;foreground\x1b\\").is_none());
        assert!(kitty_color::parse(b"\x1b]22;foreground=#fff\x1b\\").is_none());
    }

    // ---- iterm2_host ----

    #[test]
    fn iterm2_set_user_var_round_trip() {
        // "hello" base64
        let cmd = iterm2_host::parse(b"\x1b]1337;SetUserVar=branch=aGVsbG8=\x1b\\").unwrap();
        assert_eq!(
            cmd,
            iterm2_host::HostCommand::SetUserVar {
                name: "branch".to_string(),
                value: "hello".to_string()
            }
        );
        let mut state = iterm2_host::HostState::new();
        let policy = iterm2_host::Policy::default();
        assert_eq!(
            state.apply(&cmd, &policy, None),
            iterm2_host::Outcome::Applied
        );
        assert_eq!(state.user_var("branch"), Some("hello"));
        let unset = iterm2_host::parse(b"\x1b]1337;SetUserVar=branch=\x07").unwrap();
        state.apply(&unset, &policy, None);
        assert_eq!(state.user_var("branch"), None);
    }

    #[test]
    fn iterm2_user_var_hostile_values_refused() {
        // base64 of a control character
        assert!(iterm2_host::parse(b"\x1b]1337;SetUserVar=x=Bg==\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;SetUserVar=bad name=aGk=\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;SetUserVar=x=!!!\x1b\\").is_none());
    }

    #[test]
    fn iterm2_policy_gates_default_denied() {
        let mut state = iterm2_host::HostState::new();
        let policy = iterm2_host::Policy::default();
        for seq in [
            &b"\x1b]1337;StealFocus\x1b\\"[..],
            b"\x1b]1337;ClearScrollback\x1b\\",
            b"\x1b]1337;RequestAttention=fireworks\x1b\\",
            b"\x1b]1337;SetProfile=dark\x1b\\",
            b"\x1b]1337;CopyToClipboard=general\x1b\\",
        ] {
            let cmd = iterm2_host::parse(seq).unwrap();
            assert!(matches!(
                state.apply(&cmd, &policy, None),
                iterm2_host::Outcome::Denied(_)
            ));
        }
        assert_eq!(state.denied(), 5);
        let mark = iterm2_host::parse(b"\x1b]1337;SetMark\x1b\\").unwrap();
        assert_eq!(
            state.apply(&mark, &policy, None),
            iterm2_host::Outcome::Applied
        );
        assert_eq!(state.marks(), 1);
    }

    #[test]
    fn iterm2_clipboard_capture_flow() {
        let mut state = iterm2_host::HostState::new();
        let policy = iterm2_host::Policy {
            allow_clipboard_capture: true,
            ..Default::default()
        };
        let start = iterm2_host::parse(b"\x1b]1337;CopyToClipboard=general\x1b\\").unwrap();
        assert_eq!(
            state.apply(&start, &policy, None),
            iterm2_host::Outcome::Applied
        );
        assert_eq!(state.feed_capture(b"copied text"), 11);
        let end = iterm2_host::parse(b"\x1b]1337;EndCopy\x1b\\").unwrap();
        match state.apply(&end, &policy, None) {
            iterm2_host::Outcome::ClipboardReady { name, bytes } => {
                assert_eq!(name, "general");
                assert_eq!(bytes, b"copied text".to_vec());
            }
            other => panic!("expected clipboard, got {other:?}"),
        }
        assert!(matches!(
            state.apply(&end, &policy, None),
            iterm2_host::Outcome::Invalid(_)
        ));
    }

    #[test]
    fn iterm2_report_cell_size_and_version() {
        let mut state = iterm2_host::HostState::new();
        let policy = iterm2_host::Policy::default();
        let cmd = iterm2_host::parse(b"\x1b]1337;ReportCellSize\x1b\\").unwrap();
        let metrics = iterm2_host::CellMetrics {
            height_px: 20.0,
            width_px: 10.0,
            scale: 2.0,
        };
        match state.apply(&cmd, &policy, Some(metrics)) {
            iterm2_host::Outcome::Reply(bytes) => {
                assert_eq!(
                    bytes,
                    b"\x1b]1337;ReportCellSize=20.00;10.00;2.00\x1b\\".to_vec()
                );
            }
            other => panic!("expected reply, got {other:?}"),
        }
        assert!(matches!(
            state.apply(&cmd, &policy, None),
            iterm2_host::Outcome::Invalid(_)
        ));
        let cmd = iterm2_host::parse(b"\x1b]1337;ShellIntegrationVersion=14\x1b\\").unwrap();
        state.apply(&cmd, &policy, None);
        assert_eq!(state.shell_integration_version(), Some(14));
    }

    #[test]
    fn iterm2_other_parsers_own_their_commands() {
        assert!(iterm2_host::parse(b"\x1b]1337;File=name=x:aGk=\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;CurrentDir=/tmp\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;RemoteHost=u@h\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;SetProfile=../../etc\x1b\\").is_none());
        assert!(iterm2_host::parse(b"\x1b]1337;RequestAttention=maybe\x1b\\").is_none());
    }

    // ---- legacy_recordings ----

    #[test]
    fn legacy_timing_parse() {
        let entries = legacy_recordings::parse_timing("0.5 10\n1 5 o\n0.000001 3 i\n").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].delay_us, 500_000);
        assert_eq!(entries[1].delay_us, 1_000_000);
        assert_eq!(entries[2].delay_us, 1);
        assert_eq!(entries[2].stream, legacy_recordings::Stream::Input);
        assert!(legacy_recordings::parse_timing("1e3 10\n").is_none());
        assert!(legacy_recordings::parse_timing("-1 10\n").is_none());
        assert!(legacy_recordings::parse_timing("0.5\n").is_none());
        assert!(legacy_recordings::parse_timing("99999 10\n").is_none());
    }

    #[test]
    fn legacy_typescript_pairing() {
        let typescript = b"Script started on 2026-12-19\nhello world\nScript done on 2026-12-19\n";
        let timing = legacy_recordings::parse_timing("0 5\n0.25 7\n").unwrap();
        let paired = legacy_recordings::pair_typescript(typescript, &timing).unwrap();
        assert_eq!(paired.frames.len(), 2);
        assert_eq!(paired.frames[0].data, b"hello".to_vec());
        assert_eq!(paired.frames[1].data, b" world\n".to_vec());
        assert_eq!(paired.duration_us, 250_000);
        assert_eq!(paired.trailing_bytes, 0);
    }

    #[test]
    fn legacy_typescript_mismatch_reported() {
        let timing = legacy_recordings::parse_timing("0 3\n").unwrap();
        let paired = legacy_recordings::pair_typescript(b"abcdef", &timing).unwrap();
        assert_eq!(paired.trailing_bytes, 3);
        assert_eq!(paired.frames.len(), 2);
        let timing = legacy_recordings::parse_timing("0 100\n").unwrap();
        let paired = legacy_recordings::pair_typescript(b"abc", &timing).unwrap();
        assert_eq!(paired.overclaimed_bytes, 97);
        assert_eq!(paired.frames[0].data, b"abc".to_vec());
    }

    #[test]
    fn legacy_ttyrec_round_trip() {
        let frames = vec![
            legacy_recordings::Frame {
                at_us: 0,
                stream: legacy_recordings::Stream::Output,
                data: b"hi".to_vec(),
            },
            legacy_recordings::Frame {
                at_us: 1_500_000,
                stream: legacy_recordings::Stream::Output,
                data: b"there".to_vec(),
            },
        ];
        let encoded = legacy_recordings::encode_ttyrec(&frames, false).unwrap();
        let parsed = legacy_recordings::parse_ttyrec(&encoded).unwrap();
        assert_eq!(parsed.frames, frames);
        assert_eq!(parsed.duration_us, 1_500_000);
    }

    #[test]
    fn legacy_ttyrec_hostile_headers() {
        // Claimed length far past the bytes present.
        let mut bytes = Vec::new();
        for word in [0u32, 0, 0xffff_ffff] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        assert!(legacy_recordings::parse_ttyrec(&bytes).is_none());
        // Truncated header.
        assert!(legacy_recordings::parse_ttyrec(&[0u8; 5]).is_none());
        // Non-monotonic stamps clamp and count.
        let mut bytes = Vec::new();
        for (sec, data) in [(10u32, &b"a"[..]), (5, &b"b"[..])] {
            for word in [sec, 0, data.len() as u32] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            bytes.extend_from_slice(data);
        }
        let parsed = legacy_recordings::parse_ttyrec(&bytes).unwrap();
        assert_eq!(parsed.non_monotonic, 1);
        assert_eq!(parsed.frames[1].at_us, 0);
    }

    #[test]
    fn legacy_playback_plan_speed_idle_seek() {
        let frames: Vec<legacy_recordings::Frame> = [0u64, 1_000_000, 11_000_000]
            .iter()
            .map(|at| legacy_recordings::Frame {
                at_us: *at,
                stream: legacy_recordings::Stream::Output,
                data: vec![b'x'],
            })
            .collect();
        let options = legacy_recordings::PlaybackOptions {
            speed_permille: 2000,
            idle_cap_us: 2_000_000,
            ..Default::default()
        };
        let plan = legacy_recordings::plan_playback(&frames, &options).unwrap();
        assert_eq!(plan.frames[1].wait_us, 500_000);
        assert_eq!(plan.frames[2].wait_us, 1_000_000);
        assert_eq!(plan.idle_capped_us, 8_000_000);
        let seek = legacy_recordings::PlaybackOptions {
            seek_us: 5_000_000,
            ..Default::default()
        };
        let plan = legacy_recordings::plan_playback(&frames, &seek).unwrap();
        assert_eq!(plan.skipped, 2);
        assert_eq!(plan.frames.len(), 1);
        let bad = legacy_recordings::PlaybackOptions {
            speed_permille: 0,
            ..Default::default()
        };
        assert!(legacy_recordings::plan_playback(&frames, &bad).is_none());
    }

    #[test]
    fn legacy_input_frames_excluded_by_default() {
        let frames = vec![
            legacy_recordings::Frame {
                at_us: 0,
                stream: legacy_recordings::Stream::Input,
                data: b"secret".to_vec(),
            },
            legacy_recordings::Frame {
                at_us: 1,
                stream: legacy_recordings::Stream::Output,
                data: b"ok".to_vec(),
            },
        ];
        let encoded = legacy_recordings::encode_ttyrec(&frames, false).unwrap();
        assert!(!encoded.windows(6).any(|w| w == b"secret"));
        let plan = legacy_recordings::plan_playback(
            &frames,
            &legacy_recordings::PlaybackOptions::default(),
        )
        .unwrap();
        assert_eq!(plan.skipped, 1);
    }

    // ---- dec_hardware ----

    #[test]
    fn dec_decll_parse_and_apply() {
        assert_eq!(
            dec_hardware::parse_decll(b"\x1b[1;3q").unwrap(),
            vec![
                Some(dec_hardware::Led::NumLock),
                Some(dec_hardware::Led::ScrollLock)
            ]
        );
        assert_eq!(dec_hardware::parse_decll(b"\x1b[0q").unwrap(), vec![None]);
        assert!(dec_hardware::parse_decll(b"\x1b[4q").is_none());
        assert!(dec_hardware::parse_decll(b"\x1b[q").is_none());
        let mut hw = dec_hardware::Hardware::new();
        let events = hw.feed(b"\x1b[2q", 0);
        assert!(matches!(events[0], dec_hardware::Event::LedsChanged { .. }));
        assert_eq!(hw.lit_leds(), vec![dec_hardware::Led::CapsLock]);
        hw.feed(b"\x1b[0q", 0);
        assert!(hw.lit_leds().is_empty());
    }

    #[test]
    fn dec_bell_volumes() {
        assert_eq!(
            dec_hardware::parse_bell_volume(b"\x1b[0 t").unwrap(),
            (dec_hardware::BellKind::Warning, 0)
        );
        assert_eq!(
            dec_hardware::parse_bell_volume(b"\x1b[8 u").unwrap(),
            (dec_hardware::BellKind::Margin, 8)
        );
        assert!(dec_hardware::parse_bell_volume(b"\x1b[9 t").is_none());
        assert!(dec_hardware::parse_bell_volume(b"\x1b[t").is_none());
        let mut hw = dec_hardware::Hardware::new();
        hw.feed(b"\x1b[0 t", 0);
        assert_eq!(hw.on_bell(0), dec_hardware::BellAction::Suppressed);
        hw.set_visual_bell(true);
        assert_eq!(hw.on_bell(10_000), dec_hardware::BellAction::Visual);
    }

    #[test]
    fn dec_bell_rate_limit_coalesces() {
        let mut hw = dec_hardware::Hardware::new();
        assert!(matches!(
            hw.on_bell(1_000),
            dec_hardware::BellAction::Audible { .. }
        ));
        assert_eq!(hw.on_bell(1_100), dec_hardware::BellAction::Coalesced);
        assert_eq!(hw.on_bell(1_200), dec_hardware::BellAction::Coalesced);
        assert!(matches!(
            hw.on_bell(2_000),
            dec_hardware::BellAction::Audible { .. }
        ));
        assert_eq!(hw.bells_rung(), 2);
        assert_eq!(hw.bells_coalesced(), 2);
    }

    #[test]
    fn dec_margin_bell_once_per_line() {
        let mut hw = dec_hardware::Hardware::new();
        hw.set_margin_column(Some(72));
        assert!(hw.on_cursor_column(70, 0).is_none());
        assert!(hw.on_cursor_column(72, 0).is_some());
        assert!(hw.on_cursor_column(79, 10_000).is_none());
        hw.on_new_line();
        assert!(hw.on_cursor_column(75, 20_000).is_some());
    }

    #[test]
    fn dec_answerback_host_only_and_rate_limited() {
        let mut hw = dec_hardware::Hardware::new();
        assert!(hw.on_enq(0).is_none());
        assert!(hw.set_answerback(Some("CRABBY\r")));
        assert_eq!(hw.on_enq(0).unwrap(), b"CRABBY\r".to_vec());
        assert!(hw.on_enq(100).is_none());
        assert_eq!(hw.answerbacks_suppressed(), 1);
        assert!(hw.on_enq(5_000).is_some());
        assert!(!hw.set_answerback(Some("bad\x1b[31m")));
        assert!(!hw.set_answerback(Some(&"x".repeat(65))));
        assert!(hw.set_answerback(None));
        assert!(hw.on_enq(10_000).is_none());
    }

    #[test]
    fn dec_feed_split_csi_and_bel_enq() {
        let mut hw = dec_hardware::Hardware::new();
        hw.set_answerback(Some("OK"));
        assert!(hw.feed(b"\x1b[1;", 0).is_empty());
        let events = hw.feed(b"2q\x07\x05", 0);
        assert_eq!(events.len(), 3);
        assert_eq!(hw.lit_leds().len(), 2);
        assert!(matches!(events[1], dec_hardware::Event::Bell(_)));
        assert!(matches!(events[2], dec_hardware::Event::Answerback(_)));
    }

    #[test]
    fn summaries_never_carry_payload() {
        let scene = regis::parse(b"\x1bPpT\"hunter2\"\x1b\\").unwrap();
        assert!(!regis::summary(&scene).contains("hunter2"));
        let mut tek = tek4014::Tek::new();
        tek.feed(b"hunter2");
        assert!(!tek4014::summary(&tek).contains("hunter2"));
        let mut state = iterm2_host::HostState::new();
        let cmd = iterm2_host::parse(b"\x1b]1337;SetUserVar=token=aHVudGVyMg==\x1b\\").unwrap();
        state.apply(&cmd, &iterm2_host::Policy::default(), None);
        assert!(!iterm2_host::summary(&state).contains("hunter2"));
        assert!(!iterm2_host::summary(&state).contains("token"));
        let frames = vec![legacy_recordings::Frame {
            at_us: 0,
            stream: legacy_recordings::Stream::Output,
            data: b"hunter2".to_vec(),
        }];
        assert!(!legacy_recordings::summary(&frames).contains("hunter2"));
        let mut hw = dec_hardware::Hardware::new();
        hw.set_answerback(Some("hunter2"));
        assert!(!dec_hardware::summary(&hw).contains("hunter2"));
    }

    #[test]
    fn hostile_bytes_never_panic() {
        // Deterministic pseudo-random fuzz over every parser /
        // feeder: refusal is fine, panicking is not.
        let mut seed: u32 = 0x1234_5678;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..200 {
            let len = (next() % 512) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            let _ = regis::parse(&bytes);
            let _ = kitty_color::parse(&bytes);
            let _ = iterm2_host::parse(&bytes);
            let _ = legacy_recordings::parse_ttyrec(&bytes);
            let _ = legacy_recordings::typescript_body(&bytes);
            let _ = dec_hardware::parse_decll(&bytes);
            let _ = dec_hardware::parse_bell_volume(&bytes);
            let mut tek = tek4014::Tek::new();
            let _ = tek.feed(&bytes);
            let mut hw = dec_hardware::Hardware::new();
            let _ = hw.feed(&bytes, 1_000);
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = legacy_recordings::parse_timing(text);
            }
        }
    }
}
